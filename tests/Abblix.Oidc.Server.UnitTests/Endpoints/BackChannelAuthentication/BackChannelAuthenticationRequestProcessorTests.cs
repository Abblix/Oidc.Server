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
using System.Threading;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.BackChannelAuthentication;
using Abblix.Oidc.Server.Endpoints.BackChannelAuthentication.Interfaces;
using Abblix.Oidc.Server.Endpoints.BackChannelAuthentication.Validation;
using Abblix.Oidc.Server.Features.BackChannelAuthentication;
using Abblix.Oidc.Server.Features.BackChannelAuthentication.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.PairwiseIdentifiers;
using Abblix.Oidc.Server.Features.Storages;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Abblix.Utils;
using Microsoft.Extensions.Options;
using Moq;
using Xunit;
using StoredRequest = Abblix.Oidc.Server.Features.BackChannelAuthentication.BackChannelAuthenticationRequest;
using WireRequest = Abblix.Oidc.Server.Model.BackChannelAuthenticationRequest;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.BackChannelAuthentication;

/// <summary>
/// What the CIBA processor does with the session the host says authenticated.
/// </summary>
/// <remarks>
/// A device flow gives this server no way to observe who picked up the phone: the host reaches the end user,
/// the end user approves, and the host reports a session. When the request also carried an
/// <c>id_token_hint</c>, it already said who it meant, and OpenID Connect Core 1.0 Section 3.1.2.2 leaves no
/// discretion about the mismatch - the server "MUST NOT reply with an ID Token or Access Token for a
/// different user, even if they have an active session with the Authorization Server".
/// </remarks>
public class BackChannelAuthenticationRequestProcessorTests
{
    private const string Approved = "user-who-approved";
    private const string ClientId = "ciba-client";

    private readonly Mock<IBackChannelRequestStorage> _storage = new();
    private readonly Mock<IUserDeviceAuthenticationHandler> _handler = new(MockBehavior.Strict);
    private readonly Mock<ISubjectTypeConverter> _subjectTypeConverter = new(MockBehavior.Strict);
    private readonly BackChannelAuthenticationRequestProcessor _processor;

    public BackChannelAuthenticationRequestProcessorTests()
    {
        var options = new Mock<IOptionsSnapshot<OidcOptions>>();
        options.SetupGet(o => o.Value).Returns(new OidcOptions());

        // A public client, so the session's subject is what the client sees. The pairwise direction is the
        // shared comparison's own business and is covered where it lives.
        _subjectTypeConverter
            .Setup(c => c.Convert(It.IsAny<string>(), It.IsAny<ClientInfo>()))
            .Returns((string subject, ClientInfo _) => subject);

        _storage
            .Setup(s => s.StoreAsync(It.IsAny<StoredRequest>(), It.IsAny<TimeSpan>()))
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
        ResourceDefinition[]? resources = null)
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
                    Scope = [Scopes.OpenId],
                    Claims = claimsJson is null
                        ? null
                        : JsonSerializer.Deserialize<RequestedClaims>(claimsJson),
                },
                new ClientRequest { ClientId = ClientId })
            {
                ClientInfo = new ClientInfo(ClientId),
                Scope = [new ScopeDefinition(Scopes.OpenId)],
                ExpiresIn = TimeSpan.FromMinutes(5),
                IdToken = hint,
                AuthorizationDetails = authorizationDetails,
                Resources = resources ?? [],
            });
    }

    private void HostAuthenticates(string subject, Action<ValidBackChannelAuthenticationRequest>? edit = null)
    {
        Result<AuthSession, OidcError> session = new AuthSession(
            Subject: subject,
            SessionId: "session-1",
            AuthenticationTime: DateTimeOffset.UnixEpoch,
            IdentityProvider: "test");

        _handler.Setup(h => h.InitiateAuthenticationAsync(It.IsAny<ValidBackChannelAuthenticationRequest>()))
            .Callback((ValidBackChannelAuthenticationRequest request) => edit?.Invoke(request))
            .Returns(Task.FromResult(session));
    }

    // authorization_pending is an error like any other here: the request is pending once the handler succeeds.
    [Theory]
    [InlineData(ErrorCodes.AuthorizationPending)]
    [InlineData(ErrorCodes.UnknownUserId)]
    public async Task AnErrorFromTheHandler_RefusesTheRequestAndStoresNothing(string code)
    {
        Result<AuthSession, OidcError> refusal = new OidcError(code, "refused by the host");
        _handler.Setup(h => h.InitiateAuthenticationAsync(It.IsAny<ValidBackChannelAuthenticationRequest>()))
            .Returns(Task.FromResult(refusal));

        var result = await _processor.ProcessAsync(Request(null));

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(code, error.Error);
        _storage.VerifyNoOtherCalls();
    }

    /// <summary>
    /// The levels an essential <c>acr</c> requires are recorded on the stored request, read before the host
    /// is handed the request, and a request requiring none records that as an empty set. A requirement no
    /// level could satisfy, reaching here past the validator, records nothing, so completion reads it from
    /// the grant and refuses every level.
    /// </summary>
    /// <remarks>
    /// The grant's own copy of the <c>claims</c> parameter is the one a host replaces when the end user
    /// approves part of the request, so the requirement completion judges has to be kept apart from it. An
    /// empty set rather than nothing, because nothing is how a request stored by an earlier build reads.
    /// </remarks>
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

        _handler.Setup(h => h.InitiateAuthenticationAsync(It.IsAny<ValidBackChannelAuthenticationRequest>()))
            .Returns(Task.FromResult(session));

        StoredRequest? stored = null;
        _storage
            .Setup(s => s.StoreAsync(It.IsAny<StoredRequest>(), It.IsAny<TimeSpan>()))
            .Callback((StoredRequest request, TimeSpan _) => stored = request)
            .ReturnsAsync("auth-req-id");

        var result = await _processor.ProcessAsync(Request(null, claimsJson));

        Assert.True(result.TryGetSuccess(out _));
        Assert.NotNull(stored);
        Assert.Equal(expected, stored.RequiredAuthContextClassRefs);
    }

    // The handler is a host seam and may edit the request, so what was asked for must survive it,
    // or the completion-time widening check compares against an empty set.
    [Fact]
    public async Task AHandlerEmptyingTheRequestWhileItAuthenticates_LeavesTheRequestedDetailsAsTheyWere()
    {
        var stored = await StoredWhileTheHandlerEditsAsync(
            Request(null, authorizationDetails: new JsonArray(new JsonObject { ["type"] = "payment_initiation" })),
            request => request.AuthorizationDetails!.Clear());

        Assert.Equal(
            """[{"type":"payment_initiation"}]""",
            stored.RequestedAuthorizationDetails!.ToJsonString());

        Assert.Equal(
            """[{"type":"payment_initiation"}]""",
            stored.AuthorizedGrant.Context.AuthorizationDetails!.ToJsonString());
    }

    /// <summary>
    /// The grant keeps the scope, the resources and the claims the client asked for when the handler replaces them in the
    /// request it holds, and the end user the claims name stays the one completion accepts.
    /// </summary>
    [Fact]
    public async Task AHandlerEditingTheRequestWhileItAuthenticates_LeavesTheGrantAsItWasAskedFor()
    {
        var asked = new Uri("https://api.example.com");

        var stored = await StoredWhileTheHandlerEditsAsync(
            Request(
                null,
                JsonSerializer.Serialize(new { id_token = new { sub = new { value = Approved } } }),
                resources: [new ResourceDefinition(asked)]),
            request =>
            {
                request.Scope[0] = new ScopeDefinition("admin");
                request.Resources[0] = new ResourceDefinition(new Uri("https://other.example.com"));
                Assert.True(request.Model.Claims!.IdToken!.Remove(IanaClaimTypes.Sub));
            });

        var context = stored.AuthorizedGrant.Context;
        Assert.Equal(new[] { Scopes.OpenId }, context.Scope);
        Assert.Equal(new[] { asked }, context.Resources!);
        Assert.Contains(IanaClaimTypes.Sub, context.RequestedClaims!.IdToken!.Keys);
        Assert.Equal(new[] { Approved }, stored.RequestedSubjects);
    }

    private async Task<StoredRequest> StoredWhileTheHandlerEditsAsync(
        ValidBackChannelAuthenticationRequest request, Action<ValidBackChannelAuthenticationRequest> edit)
    {
        HostAuthenticates(Approved, edit);

        StoredRequest? stored = null;
        _storage
            .Setup(s => s.StoreAsync(It.IsAny<StoredRequest>(), It.IsAny<TimeSpan>()))
            .Callback((StoredRequest kept, TimeSpan _) => stored = kept)
            .ReturnsAsync("auth-req-id");

        Assert.True((await _processor.ProcessAsync(request)).TryGetSuccess(out _));
        Assert.NotNull(stored);
        return stored;
    }

    /// <summary>
    /// A host handler editing the claims of the request it was handed leaves the recorded levels as the client asked
    /// for them.
    /// </summary>
    [Fact]
    public async Task AHandlerEditingTheRequestedClaims_LeavesTheRecordedLevels()
    {
        var stored = await StoredWhileTheHandlerEditsAsync(
            Request(null, """{"id_token":{"acr":{"essential":true,"values":["urn:example:acr:strong"]}}}"""),
            request => Assert.True(request.Model.Claims!.IdToken!.Remove(IanaClaimTypes.Acr)));

        Assert.Equal(new[] { "urn:example:acr:strong" }, stored.RequiredAuthContextClassRefs);
    }

    /// <summary>
    /// Rewriting the grant's <c>authorization_details</c> in place leaves the requested set untouched.
    /// </summary>
    /// <remarks>
    /// Narrowing in place is how a host says the end user approved part of the request, and the requested
    /// set is the only record of what was asked for by the time that happens. Sharing one array between
    /// the two would make the widening check at completion compare a value against itself, which cannot
    /// refuse anything - and it would do so silently, because the shipped storage serialises both and
    /// separates them, so the defect would wait for the first host that registers an in-memory
    /// <c>IEntityStorage</c>. Reference identity is asserted through the behaviour it decides rather than
    /// on its own, so the test still means something if the copy is made somewhere else.
    /// </remarks>
    [Fact]
    public async Task NarrowingTheGrantInPlace_LeavesTheRequestedDetailsAsTheyWere()
    {
        HostAuthenticates(Approved);

        StoredRequest? stored = null;
        _storage
            .Setup(s => s.StoreAsync(It.IsAny<StoredRequest>(), It.IsAny<TimeSpan>()))
            .Callback((StoredRequest request, TimeSpan _) => stored = request)
            .ReturnsAsync("auth-req-id");

        var requested = new JsonArray(new JsonObject { ["type"] = "payment_initiation" });

        var result = await _processor.ProcessAsync(Request(null, authorizationDetails: requested));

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

    /// <summary>
    /// A hint naming somebody other than the end user who approved is refused, and nothing is stored.
    /// </summary>
    /// <remarks>
    /// Storing is the irreversible half: an <c>auth_req_id</c> that reached the client would be redeemable
    /// for tokens minted against the wrong session, and the client has no way to notice. The refusal
    /// therefore has to come before the store, which is what the second assertion pins.
    /// </remarks>
    [Fact]
    public async Task AHintNamingSomebodyElse_IsRefusedBeforeAnythingIsStored()
    {
        HostAuthenticates(Approved);

        var result = await _processor.ProcessAsync(Request("somebody-else"));

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.AccessDenied, error.Error);
        _storage.Verify(
            s => s.StoreAsync(It.IsAny<StoredRequest>(), It.IsAny<TimeSpan>()),
            Times.Never);
    }

    /// <summary>
    /// A hint naming the end user who approved is accepted.
    /// </summary>
    /// <remarks>
    /// The control for the case above: without it the same assertions would hold over a processor that
    /// refused every request carrying a hint at all.
    /// </remarks>
    [Fact]
    public async Task AHintNamingTheEndUserWhoApproved_IsAccepted()
    {
        HostAuthenticates(Approved);

        var result = await _processor.ProcessAsync(Request(Approved));

        Assert.True(result.TryGetSuccess(out _));
    }

    /// <summary>
    /// A request that named nobody is accepted whoever approved, which is the ordinary CIBA case.
    /// </summary>
    /// <remarks>
    /// Stated because the comparison must not become a requirement to send a hint: the parameter is optional,
    /// and a request identifying the end user by <c>login_hint</c> alone says nothing for this check to
    /// compare against.
    /// </remarks>
    [Fact]
    public async Task ARequestWithoutAHint_IsAcceptedWhoeverApproved()
    {
        HostAuthenticates(Approved);

        var result = await _processor.ProcessAsync(Request(null));

        Assert.True(result.TryGetSuccess(out _));
    }

    /// <summary>
    /// A <c>claims</c> request naming an end user binds exactly as an <c>id_token_hint</c> does.
    /// </summary>
    /// <remarks>
    /// The second of the two parameters OpenID Connect Core 1.0 Section 3.1.2.2 puts under one requirement,
    /// and the one that needs no token: a client can name an end user it holds no ID token for. This
    /// endpoint accepts <c>claims</c> and already carries it onto the issued token, so leaving the subject
    /// in it unread would answer for whoever the host reached instead.
    /// </remarks>
    [Fact]
    public async Task AClaimsRequestNamingSomebodyElse_IsRefused()
    {
        HostAuthenticates(Approved);

        var result = await _processor.ProcessAsync(
            Request(null, RequestingSubject("somebody-else")));

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.AccessDenied, error.Error);
    }

    /// <summary>
    /// A <c>claims</c> request naming the end user the host reaches is accepted.
    /// </summary>
    /// <remarks>
    /// The control: without it the case above would hold over a processor that refused every request
    /// carrying a claims parameter at all.
    /// </remarks>
    [Fact]
    public async Task AClaimsRequestNamingTheEndUserReached_IsAccepted()
    {
        HostAuthenticates(Approved);

        var result = await _processor.ProcessAsync(Request(null, RequestingSubject(Approved)));

        Assert.True(result.TryGetSuccess(out _));
    }

    /// <summary>
    /// Both parameters naming different end users leave nobody acceptable.
    /// </summary>
    /// <remarks>
    /// What says the two constraints are independent rather than one overwriting the other. Whichever were
    /// being ignored, the request would be answered for an end user the other explicitly ruled out.
    /// </remarks>
    [Fact]
    public async Task TheTwoParametersNamingDifferentEndUsers_AreRefused()
    {
        HostAuthenticates(Approved);

        var result = await _processor.ProcessAsync(
            Request(Approved, RequestingSubject("somebody-else")));

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.AccessDenied, error.Error);
    }

    /// <summary>
    /// A <c>claims</c> parameter naming one acceptable <c>sub</c>, in the shape the wire carries.
    /// </summary>
    private static string RequestingSubject(string subject) =>
        JsonSerializer.Serialize(new { id_token = new { sub = new { value = subject } } });
}
