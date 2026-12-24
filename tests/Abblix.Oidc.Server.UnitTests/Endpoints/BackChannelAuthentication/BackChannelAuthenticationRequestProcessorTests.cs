// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.BackChannelAuthentication;
using Abblix.Oidc.Server.Endpoints.BackChannelAuthentication.Interfaces;
using Abblix.Oidc.Server.Endpoints.BackChannelAuthentication.Validation;
using Abblix.Oidc.Server.Features.BackChannelAuthentication.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.PairwiseIdentifiers;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Model;
using Abblix.Utils;
using Microsoft.Extensions.Options;
using Moq;
using Xunit;
using StoredRequest = Abblix.Oidc.Server.Features.BackChannelAuthentication.BackChannelAuthenticationRequest;
using WireRequest = Abblix.Oidc.Server.Model.BackChannelAuthenticationRequest;
using Abblix.Oidc.Server.Features.MultiTenancy;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.BackChannelAuthentication;

// OpenID Connect Core 1.0 section 3.1.2.2: the server "MUST NOT reply with an ID Token or Access Token for a
// different user, even if they have an active session with the Authorization Server".
public class BackChannelAuthenticationRequestProcessorTests
{
    private const string Approved = "user-who-approved";
    private const string ClientId = "ciba-client";

    // Not the default, so a retention using the default as a constant is told apart from one read from settings.
    private static readonly TimeSpan MaximumExpiry = TimeSpan.FromMinutes(7);

    private readonly Mock<IBackChannelRequestStorage> _storage = new();
    private readonly Mock<IUserDeviceAuthenticationHandler> _handler = new(MockBehavior.Strict);
    private readonly Mock<ISubjectTypeConverter> _subjectTypeConverter = new(MockBehavior.Strict);
    private readonly BackChannelAuthenticationRequestProcessor _processor;

    public BackChannelAuthenticationRequestProcessorTests()
    {
        var options = new Mock<IOptionsSnapshot<OidcOptions>>();
        options.SetupGet(o => o.Value).Returns(
            new OidcOptions { BackChannelAuthentication = { MaximumExpiry = MaximumExpiry } });

        // A public client, so the session's subject is what the client sees.
        _subjectTypeConverter
            .Setup(c => c.Convert(TestTenant.Matched, It.IsAny<string>(), It.IsAny<ClientInfo>()))
            .Returns((TenantDefinition _, string subject, ClientInfo _) => subject);

        _storage
            .Setup(s => s.StoreAsync(TestTenant.Matched, It.IsAny<StoredRequest>(), It.IsAny<TimeSpan>()))
            .ReturnsAsync("auth-req-id");

        _processor = new BackChannelAuthenticationRequestProcessor(
            _storage.Object,
            options.Object,
            _handler.Object,
            TimeProvider.System,
            _subjectTypeConverter.Object);
    }

    private ValidBackChannelAuthenticationRequest Request(
        string? hintedSubject,
        string? claimsJson = null,
        JsonArray? authorizationDetails = null,
        bool namesScope = true,
        TimeSpan? expiresIn = null,
        string[]? named = null,
        string[]? allowedGrantTypes = null)
    {
        var hint = hintedSubject is null
            ? null
            : new JsonWebToken
            {
                Payload = { Subject = hintedSubject, Audiences = [ClientId] },
            };

        return new ValidBackChannelAuthenticationRequest(
            new BackChannelAuthenticationValidationContext(
                new WireRequest
                {
                    Scope = named ?? (namesScope ? [Scopes.OpenId] : []),
                    Claims = claimsJson is null
                        ? null
                        : JsonSerializer.Deserialize<RequestedClaims>(claimsJson),
                },
                new ClientRequest { ClientId = ClientId })
            {
                ClientInfo = new ClientInfo(ClientId) { AllowedGrantTypes = allowedGrantTypes },
                Scope = [new ScopeDefinition(Scopes.OpenId)],
                ExpiresIn = expiresIn ?? TimeSpan.FromMinutes(5),
                IdToken = hint,
                AuthorizationDetails = authorizationDetails,
            });
    }

    private void HostAuthenticates(string subject)
    {
        Result<AuthSession, OidcError> session = new AuthSession(
            Subject: subject,
            SessionId: "session-1",
            AuthenticationTime: DateTimeOffset.UnixEpoch,
            IdentityProvider: "test");

        _handler.Setup(h => h.InitiateAuthenticationAsync(TestTenant.Matched, It.IsAny<ValidBackChannelAuthenticationRequest>()))
            .Returns(Task.FromResult(session));
    }

    // The handler is a host seam and may edit the request, so what was asked for must survive it,
    // or the completion-time widening check compares against an empty set.
    [Fact]
    public async Task AHandlerEmptyingTheRequestWhileItAuthenticates_LeavesTheRequestedDetailsAsTheyWere()
    {
        var requested = new JsonArray(new JsonObject { ["type"] = "payment_initiation" });

        Result<AuthSession, OidcError> session = new AuthSession(
            Subject: Approved,
            SessionId: "session-1",
            AuthenticationTime: DateTimeOffset.UnixEpoch,
            IdentityProvider: "test");

        _handler.Setup(h => h.InitiateAuthenticationAsync(TestTenant.Matched, It.IsAny<ValidBackChannelAuthenticationRequest>()))
            .Callback((TenantDefinition _, ValidBackChannelAuthenticationRequest r) => r.AuthorizationDetails?.Clear())
            .Returns(Task.FromResult(session));

        StoredRequest? stored = null;
        _storage
            .Setup(s => s.StoreAsync(TestTenant.Matched, It.IsAny<StoredRequest>(), It.IsAny<TimeSpan>()))
            .Callback((TenantDefinition _, StoredRequest request, TimeSpan _) => stored = request)
            .ReturnsAsync("auth-req-id");

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, Request(null, authorizationDetails: requested));

        Assert.True(result.TryGetSuccess(out _));
        Assert.NotNull(stored);

        Assert.Equal(
            """[{"type":"payment_initiation"}]""",
            stored.RequestedAuthorizationDetails!.ToJsonString());

        Assert.Equal(
            """[{"type":"payment_initiation"}]""",
            stored.AuthorizedGrant.Context.AuthorizationDetails!.ToJsonString());
    }

    // The grant's claims may be replaced on approval, so the levels are stored apart: none as an empty set, and
    // a requirement no level satisfies as null, which makes completion read the grant and refuse every level.
    [Theory]
    [InlineData("""{"id_token":{"acr":{"essential":true,"values":["urn:example:acr:strong"]}}}""", new[] { "urn:example:acr:strong" })]
    [InlineData("""{"id_token":{"acr":{"values":["urn:example:acr:strong"]}}}""", new string[0])]
    [InlineData(null, new string[0])]
    [InlineData("""{"id_token":{"acr":{"essential":true,"values":[]}}}""", null)]
    public async Task TheRequiredLevels_AreRecordedOnTheStoredRequest(string? claimsJson, string[]? expected)
    {
        Result<AuthSession, OidcError> session = new AuthSession(
            Subject: Approved,
            SessionId: "session-1",
            AuthenticationTime: DateTimeOffset.UnixEpoch,
            IdentityProvider: "test");

        _handler.Setup(h => h.InitiateAuthenticationAsync(TestTenant.Matched, It.IsAny<ValidBackChannelAuthenticationRequest>()))
            .Returns(Task.FromResult(session));

        StoredRequest? stored = null;
        _storage
            .Setup(s => s.StoreAsync(TestTenant.Matched, It.IsAny<StoredRequest>(), It.IsAny<TimeSpan>()))
            .Callback((TenantDefinition _, StoredRequest request, TimeSpan _) => stored = request)
            .ReturnsAsync("auth-req-id");

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, Request(null, claimsJson));

        Assert.True(result.TryGetSuccess(out _));
        Assert.NotNull(stored);
        Assert.Equal(expected, stored.RequiredAuthContextClassRefs);
    }

    // The requested set is the only record of what was asked, so it must not share the grant's array. The shipped
    // storage serializes both and would hide the sharing, which an in-memory IEntityStorage would expose.
    [Fact]
    public async Task NarrowingTheGrantInPlace_LeavesTheRequestedDetailsAsTheyWere()
    {
        HostAuthenticates(Approved);

        StoredRequest? stored = null;
        _storage
            .Setup(s => s.StoreAsync(TestTenant.Matched, It.IsAny<StoredRequest>(), It.IsAny<TimeSpan>()))
            .Callback((TenantDefinition _, StoredRequest request, TimeSpan _) => stored = request)
            .ReturnsAsync("auth-req-id");

        var requested = new JsonArray(new JsonObject { ["type"] = "payment_initiation" });

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, Request(null, authorizationDetails: requested));

        Assert.True(result.TryGetSuccess(out _));
        Assert.NotNull(stored);

        var granted = stored.AuthorizedGrant.Context.AuthorizationDetails;
        Assert.NotNull(granted);
        granted.Clear();
        granted.Add(new JsonObject { ["type"] = "admin_access" });

        Assert.Equal(
            """[{"type":"payment_initiation"}]""",
            stored.RequestedAuthorizationDetails!.ToJsonString());
    }

    // A stored auth_req_id could be redeemed for tokens of the wrong session, so refuse before the store.
    [Fact]
    public async Task AHintNamingSomebodyElse_IsRefusedBeforeAnythingIsStored()
    {
        HostAuthenticates(Approved);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, Request("somebody-else"));

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.AccessDenied, error.Error);
        _storage.Verify(
            s => s.StoreAsync(It.IsAny<TenantDefinition>(), It.IsAny<StoredRequest>(), It.IsAny<TimeSpan>()),
            Times.Never);
    }

    // authorization_pending is an error like any other here: the request is pending once the handler succeeds.
    [Theory]
    [InlineData(ErrorCodes.AuthorizationPending)]
    [InlineData(ErrorCodes.UnknownUserId)]
    public async Task AnErrorFromTheHandler_RefusesTheRequestAndStoresNothing(string code)
    {
        Result<AuthSession, OidcError> refusal = new OidcError(code, "refused by the host");
        _handler.Setup(h => h.InitiateAuthenticationAsync(TestTenant.Matched, It.IsAny<ValidBackChannelAuthenticationRequest>()))
            .Returns(Task.FromResult(refusal));

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, Request(null));

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(code, error.Error);
        _storage.VerifyNoOtherCalls();
    }

    // The control for AHintNamingSomebodyElse_IsRefusedBeforeAnythingIsStored: a processor refusing every
    // hint would pass that test too.
    [Fact]
    public async Task AHintNamingTheEndUserWhoApproved_IsAccepted()
    {
        HostAuthenticates(Approved);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, Request(Approved));

        Assert.True(result.TryGetSuccess(out _));
    }

    // The scope validator serves the client's default without rewriting the request, so the grant reads
    // whether a scope was named from the request as sent.
    [Theory]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public async Task TheStoredGrant_SaysWhetherTheClientNamedAScope(bool namesScope, bool expected)
    {
        HostAuthenticates(Approved);
        StoredRequest? stored = null;
        _storage
            .Setup(s => s.StoreAsync(TestTenant.Matched, It.IsAny<StoredRequest>(), It.IsAny<TimeSpan>()))
            .Callback((TenantDefinition _, StoredRequest request, TimeSpan _) => stored = request)
            .ReturnsAsync("auth-req-id");

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, Request(null, namesScope: namesScope));

        Assert.True(result.TryGetSuccess(out _));
        Assert.Equal(expected, stored?.AuthorizedGrant.Context.ClientNamedNoScope);
    }

    [Theory]
    [InlineData(false, true)]
    [InlineData(true, false)]
    public async Task TheStoredGrant_OfARequestNamingOnlyOfflineAccess_NamesNoScopeUnlessTheClientMayReceiveIt(
        bool mayReceiveRefreshToken, bool expected)
    {
        HostAuthenticates(Approved);
        StoredRequest? stored = null;
        _storage
            .Setup(s => s.StoreAsync(TestTenant.Matched, It.IsAny<StoredRequest>(), It.IsAny<TimeSpan>()))
            .Callback((TenantDefinition _, StoredRequest request, TimeSpan _) => stored = request)
            .ReturnsAsync("auth-req-id");

        var result = await _processor.ProcessAsync(
            SingleIssuer.Tenant,
            Request(
                null,
                named: [Scopes.OfflineAccess],
                allowedGrantTypes: mayReceiveRefreshToken ? [GrantTypes.Ciba, GrantTypes.RefreshToken] : [GrantTypes.Ciba]));

        Assert.True(result.TryGetSuccess(out _));
        Assert.Equal(expected, stored?.AuthorizedGrant.Context.ClientNamedNoScope);
    }

    // The hint is optional, so the comparison must not turn into a requirement to send one.
    [Fact]
    public async Task ARequestWithoutAHint_IsAcceptedWhoeverApproved()
    {
        HostAuthenticates(Approved);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, Request(null));

        Assert.True(result.TryGetSuccess(out _));
    }

    // OpenID Connect Core 1.0 section 3.1.2.2 puts a claims sub under the same requirement as id_token_hint.
    [Fact]
    public async Task AClaimsRequestNamingSomebodyElse_IsRefused()
    {
        HostAuthenticates(Approved);

        var result = await _processor.ProcessAsync(
            SingleIssuer.Tenant,
            Request(null, RequestingSubject("somebody-else")));

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.AccessDenied, error.Error);
    }

    // The control for AClaimsRequestNamingSomebodyElse_IsRefused: a processor refusing every claims parameter
    // would pass that test too.
    [Fact]
    public async Task AClaimsRequestNamingTheEndUserReached_IsAccepted()
    {
        HostAuthenticates(Approved);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, Request(null, RequestingSubject(Approved)));

        Assert.True(result.TryGetSuccess(out _));
    }

    // The two constraints are independent: neither overwrites the other.
    [Fact]
    public async Task TheTwoParametersNamingDifferentEndUsers_AreRefused()
    {
        HostAuthenticates(Approved);

        var result = await _processor.ProcessAsync(
            SingleIssuer.Tenant,
            Request(Approved, RequestingSubject("somebody-else")));

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.AccessDenied, error.Error);
    }

    // A ping client polls only when notified, maybe long after a short expiry, and CIBA Core 1.0 section 11
    // answers expired_token, so every request is kept past expiry by the longest lifetime granted.
    [Theory]
    [InlineData(10)]
    [InlineData(300)]
    public async Task ARequestIsKeptPastItsExpiryForTheLongestLifetimeGranted(int expiresInSeconds)
    {
        HostAuthenticates(Approved);

        var expiresIn = TimeSpan.FromSeconds(expiresInSeconds);
        TimeSpan? keptFor = null;
        _storage
            .Setup(s => s.StoreAsync(TestTenant.Matched, It.IsAny<StoredRequest>(), It.IsAny<TimeSpan>()))
            .Callback((TenantDefinition _, StoredRequest _, TimeSpan retention) => keptFor = retention)
            .ReturnsAsync("auth-req-id");

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, Request(null, expiresIn: expiresIn));

        Assert.True(result.TryGetSuccess(out _));
        Assert.Equal(expiresIn + MaximumExpiry, keptFor);
    }

    private static string RequestingSubject(string subject) =>
        JsonSerializer.Serialize(new { id_token = new { sub = new { value = subject } } });
}
