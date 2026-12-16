// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Linq;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Token.Grants;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.TokenExchange;
using Abblix.Oidc.Server.Model;
using Microsoft.Extensions.DependencyInjection;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Token;

public partial class TokenExchangeGrantHandlerTests
{
    private const string ClientId = "test-client";
    private const string SubjectTokenWire = "header.payload.signature";
    private const string TestSubject = "user-7";
    private const string TestSessionId = "test-session";
    private static readonly DateTimeOffset TestAuthenticationTime = new(2024, 1, 15, 11, 0, 0, TimeSpan.Zero);


    // RFC 8693 section 2.1 and RFC 6749 section 5.2: a request without subject_token or its type is
    // invalid_request.
    [Theory]
    [InlineData(null, TokenExchangeTokenTypes.AccessToken)]
    [InlineData(SubjectTokenWire, null)]
    public async Task AuthorizeAsync_MissingRequiredParameter_ReturnsInvalidRequest(
        string? subjectToken, string? subjectTokenType)
    {
        var handler = CreateHandlerWithoutResolvers();
        var request = new TokenRequest
        {
            GrantType = GrantTypes.TokenExchange,
            SubjectToken = subjectToken,
            SubjectTokenType = subjectTokenType is null ? null : new Uri(subjectTokenType),
        };

        var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, request, ClientWithAllowlist(null), Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
    }

    [Fact]
    public async Task ValidSubjectToken_DispatchedToTypedResolver_ReturnsAuthorizedGrant()
    {
        var ctx = new SubjectTokenContext(
            Subject: TestSubject, Issuer: "https://issuer", Scope: [Scopes.OpenId], AuthorizationDetails: null)
            { SessionId = TestSessionId, AuthenticationTime = TestAuthenticationTime, OriginalClientId = ClientId };
        var (handler, _) = CreateHandlerWith(TokenExchangeTokenTypes.AccessToken, ctx);
        var clientInfo = ClientWithAllowlist(TokenExchangeTokenTypes.AccessToken);
        var request = ExchangeRequest(TokenExchangeTokenTypes.AccessToken);

        var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, request, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.Equal(TestSubject, grant.AuthSession.Subject);
        Assert.Equal(ClientId, grant.Context.ClientId);
    }

    [Fact]
    public async Task SubjectTokenAuthorizationDetails_ForwardedToContext_ByteExact()
    {
        const string adWire = """[{"type":"payment_initiation","actions":["initiate"]}]""";
        var adNode = (JsonArray)JsonNode.Parse(adWire)!;
        var ctx = new SubjectTokenContext(
            Subject: TestSubject, Issuer: null, Scope: null, AuthorizationDetails: adNode)
            { SessionId = TestSessionId, AuthenticationTime = TestAuthenticationTime, OriginalClientId = ClientId };
        var (handler, _) = CreateHandlerWith(TokenExchangeTokenTypes.AccessToken, ctx);
        var clientInfo = ClientWithAllowlist(TokenExchangeTokenTypes.AccessToken);
        var request = ExchangeRequest(TokenExchangeTokenTypes.AccessToken);

        var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, request, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.NotNull(grant.Context.AuthorizationDetails);
        Assert.Equal(adWire, grant.Context.AuthorizationDetails.ToJsonString());
    }

    // The subject token's binding binds the exchange grant, so the token endpoint requires its proof (RFC 9449
    // section 5, RFC 8705 section 4).
    [Fact]
    public async Task TheSubjectTokensBinding_BindsTheExchangeGrant()
    {
        var ctx = new SubjectTokenContext(TestSubject, Issuer: null, Scope: null, AuthorizationDetails: null)
        {
            SessionId = TestSessionId,
            AuthenticationTime = TestAuthenticationTime,
            OriginalClientId = ClientId,
            ProofKeyThumbprint = "the-dpop-key-thumbprint",
            CertificateSha256Thumbprint = "the-certificate-thumbprint",
        };
        var (handler, _) = CreateHandlerWith(TokenExchangeTokenTypes.AccessToken, ctx);

        var result = await handler.AuthorizeAsync(
            SingleIssuer.Tenant,
            ExchangeRequest(TokenExchangeTokenTypes.AccessToken),
            ClientWithAllowlist(TokenExchangeTokenTypes.AccessToken),
            Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.Equal("the-dpop-key-thumbprint", grant.Context.ProofKeyThumbprint);
        Assert.Equal("the-certificate-thumbprint", grant.Context.CertificateSha256Thumbprint);
    }

    [Fact]
    public async Task UnregisteredSubjectTokenType_RejectsWithInvalidRequest()
    {
        // No resolver registered for the request's type. ALLOWLIST is null so the per-client
        // check passes through, but the keyed lookup at the resolver step fails.
        var handler = CreateHandlerWithoutResolvers();
        var clientInfo = ClientWithAllowlist(null);
        var request = ExchangeRequest(TokenExchangeTokenTypes.Saml2);

        var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, request, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
        Assert.Contains("saml2", error.ErrorDescription);
        Assert.Contains("not supported", error.ErrorDescription);
    }

    // RFC 8693 section 3: a token type is an identifier compared as written.
    [Fact]
    public async Task ATokenTypeSpelledOtherwise_ReachesNoResolver()
    {
        var ctx = new SubjectTokenContext(TestSubject, Issuer: null, Scope: null, AuthorizationDetails: null)
            { SessionId = TestSessionId, AuthenticationTime = TestAuthenticationTime, OriginalClientId = ClientId };
        var (handler, _) = CreateHandlerWith(TokenExchangeTokenTypes.AccessToken, ctx);

        var result = await handler.AuthorizeAsync(
            SingleIssuer.Tenant,
            ExchangeRequest(UpperCaseScheme(TokenExchangeTokenTypes.AccessToken)),
            ClientWithAllowlist(null),
            Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
    }

    // The allow list is compared as written too, even where a resolver answers the other spelling.
    [Fact]
    public async Task ATokenTypeSpelledOtherwise_IsNotInTheAllowList()
    {
        var spelledOtherwise = UpperCaseScheme(TokenExchangeTokenTypes.AccessToken);
        var ctx = new SubjectTokenContext(TestSubject, Issuer: null, Scope: null, AuthorizationDetails: null)
            { SessionId = TestSessionId, AuthenticationTime = TestAuthenticationTime, OriginalClientId = ClientId };
        var (handler, _) = CreateHandlerWith(spelledOtherwise, ctx);

        var result = await handler.AuthorizeAsync(
            SingleIssuer.Tenant,
            ExchangeRequest(spelledOtherwise),
            ClientWithAllowlist(TokenExchangeTokenTypes.AccessToken),
            Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
    }

    private static string UpperCaseScheme(string uri)
        => string.Concat(uri[..uri.IndexOf(':')].ToUpperInvariant(), uri[uri.IndexOf(':')..]);

    [Fact]
    public async Task EmptyAllowlist_RejectsEveryRequest()
    {
        var handler = CreateHandlerWithoutResolvers();
        // An empty allow list denies every type.
        var clientInfo = ClientWithAllowlist();
        var request = ExchangeRequest(TokenExchangeTokenTypes.AccessToken);

        var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, request, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
        Assert.Contains("not permitted", error.ErrorDescription);
    }

    [Fact]
    public async Task SubjectTokenTypeNotInAllowlist_Rejected()
    {
        var handler = CreateHandlerWithoutResolvers();
        var clientInfo = ClientWithAllowlist(TokenExchangeTokenTypes.IdToken);
        var request = ExchangeRequest(TokenExchangeTokenTypes.AccessToken);

        var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, request, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
        Assert.Contains("allow list", error.ErrorDescription);
    }

    // Revoking the subject token's family must refuse the exchanged token too.
    [Theory]
    [InlineData("grant_of_the_subject_token")]
    [InlineData(null)]
    public async Task ExchangedGrant_CarriesTheSubjectTokensFamily(string? grantId)
    {
        var subject = new SubjectTokenContext("alice", null, [Scopes.OpenId], null)
        {
            SessionId = TestSessionId, AuthenticationTime = TestAuthenticationTime,
            OriginalClientId = ClientId,
            GrantId = grantId,
        };
        var (handler, _) = CreateHandlerWith(TokenExchangeTokenTypes.AccessToken, subject);

        var result = await handler.AuthorizeAsync(
            SingleIssuer.Tenant,
            ExchangeRequest(TokenExchangeTokenTypes.AccessToken),
            ClientWithAllowlist(TokenExchangeTokenTypes.AccessToken),
            Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.Equal(grantId, grant.GrantId);
    }

    // An exchange never extends the authority it hands on.
    [Theory]
    [InlineData("grant_of_the_subject_token")]
    [InlineData(null)]
    public async Task ExchangedGrant_ExpiresNoLaterThanTheSubjectToken(string? grantId)
    {
        var subjectExpiresAt = new DateTimeOffset(2024, 1, 15, 13, 0, 0, TimeSpan.Zero);
        var subject = new SubjectTokenContext("alice", null, [Scopes.OpenId], null)
        {
            SessionId = TestSessionId, AuthenticationTime = TestAuthenticationTime,
            OriginalClientId = ClientId,
            GrantId = grantId,
            ExpiresAt = subjectExpiresAt,
        };
        var (handler, _) = CreateHandlerWith(TokenExchangeTokenTypes.AccessToken, subject);

        var result = await handler.AuthorizeAsync(
            SingleIssuer.Tenant,
            ExchangeRequest(TokenExchangeTokenTypes.AccessToken),
            ClientWithAllowlist(TokenExchangeTokenTypes.AccessToken),
            Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.Equal(subjectExpiresAt, grant.ExpiresNoLaterThan);
    }

    [Fact]
    public async Task DelegationFlow_BuildsActClaimWithActorSubject()
    {
        var subject = new SubjectTokenContext("alice", null, [Scopes.OpenId], null) { SessionId = TestSessionId, AuthenticationTime = TestAuthenticationTime, OriginalClientId = ClientId };
        var actor = new SubjectTokenContext("svc-worker-7", null, null, null) { SessionId = TestSessionId, AuthenticationTime = TestAuthenticationTime, OriginalClientId = ClientId };
        const string actorWire = "actor.jwt";
        var (handler, resolverMock) = CreateHandlerWith(TokenExchangeTokenTypes.AccessToken, subject);
        resolverMock
            .Setup(r => r.ResolveAsync(TestTenant.Matched, It.IsAny<ClientInfo>(), It.IsAny<IClientInfoProvider>(), actorWire, It.IsAny<Uri>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(actor);
        var clientInfo = ClientWithAllowlist(TokenExchangeTokenTypes.AccessToken);
        var request = ExchangeRequest(TokenExchangeTokenTypes.AccessToken) with
        {
            ActorToken = actorWire,
            ActorTokenType = new Uri(TokenExchangeTokenTypes.AccessToken),
        };

        // A token of the caller's own, told apart from every other, so each resolution can be shown to have
        // received it: an exchange spends nothing, so a resolver making a remote call may stop when the caller does.
        using var caller = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);

        var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, request, clientInfo, Mock.Of<IClientInfoProvider>(), caller.Token);

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.Equal("alice", grant.AuthSession.Subject);
        Assert.NotNull(grant.Context.Actor);
        Assert.Equal("svc-worker-7", grant.Context.Actor["sub"]!.GetValue<string>());
        Assert.Null(grant.Context.Actor["act"]);
        resolverMock.Verify(r => r.ResolveAsync(TestTenant.Matched, clientInfo, It.IsAny<IClientInfoProvider>(), SubjectTokenWire, It.IsAny<Uri>(), caller.Token), Times.Once);
        resolverMock.Verify(r => r.ResolveAsync(TestTenant.Matched, clientInfo, It.IsAny<IClientInfoProvider>(), actorWire, It.IsAny<Uri>(), caller.Token), Times.Once);
    }

    // Revoking the end user's session must reach a delegated token too.
    [Fact]
    public async Task ExchangedToken_BelongsToTheSubjectTokensSession_NotTheActors()
    {
        const string subjectSession = "subject-session";
        var subject = new SubjectTokenContext("alice", null, [Scopes.OpenId], null)
            { SessionId = subjectSession, AuthenticationTime = TestAuthenticationTime, OriginalClientId = ClientId };
        var actor = new SubjectTokenContext("svc-worker-7", null, null, null)
            { SessionId = "actor-session", AuthenticationTime = TestAuthenticationTime, OriginalClientId = ClientId };
        const string actorWire = "actor.jwt";
        var (handler, resolverMock) = CreateHandlerWith(TokenExchangeTokenTypes.AccessToken, subject);
        resolverMock
            .Setup(r => r.ResolveAsync(TestTenant.Matched, It.IsAny<ClientInfo>(), It.IsAny<IClientInfoProvider>(), actorWire, It.IsAny<Uri>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(actor);
        var request = ExchangeRequest(TokenExchangeTokenTypes.AccessToken) with
        {
            ActorToken = actorWire,
            ActorTokenType = new Uri(TokenExchangeTokenTypes.AccessToken),
        };

        var result = await handler.AuthorizeAsync(
            SingleIssuer.Tenant, request, ClientWithAllowlist(TokenExchangeTokenTypes.AccessToken),
            Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.Equal(subjectSession, grant.AuthSession.SessionId);
    }

    // An exchange must not pass for a new sign-in, so it tells of the subject token's one.
    [Fact]
    public async Task ExchangedToken_TellsOfTheSubjectTokensSignIn_NotTheActors()
    {
        var subjectSignedInAt = new DateTimeOffset(2024, 1, 15, 9, 30, 0, TimeSpan.Zero);
        var subject = new SubjectTokenContext("alice", null, [Scopes.OpenId], null)
        {
            SessionId = TestSessionId,
            AuthenticationTime = subjectSignedInAt,
            AuthContextClassRef = "urn:example:acr:subject",
            AuthenticationMethodReferences = ["pwd", "otp"],
            OriginalClientId = ClientId,
        };
        var actor = new SubjectTokenContext("svc-worker-7", null, null, null)
        {
            SessionId = "actor-session",
            AuthenticationTime = subjectSignedInAt.AddHours(1),
            AuthContextClassRef = "urn:example:acr:actor",
            AuthenticationMethodReferences = ["hwk"],
            OriginalClientId = ClientId,
        };
        const string actorWire = "actor.jwt";
        var (handler, resolverMock) = CreateHandlerWith(TokenExchangeTokenTypes.AccessToken, subject);
        resolverMock
            .Setup(r => r.ResolveAsync(TestTenant.Matched, It.IsAny<ClientInfo>(), It.IsAny<IClientInfoProvider>(), actorWire, It.IsAny<Uri>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(actor);
        var request = ExchangeRequest(TokenExchangeTokenTypes.AccessToken) with
        {
            ActorToken = actorWire,
            ActorTokenType = new Uri(TokenExchangeTokenTypes.AccessToken),
        };

        var result = await handler.AuthorizeAsync(
            SingleIssuer.Tenant, request, ClientWithAllowlist(TokenExchangeTokenTypes.AccessToken),
            Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.Equal(subjectSignedInAt, grant.AuthSession.AuthenticationTime);
        Assert.Equal("urn:example:acr:subject", grant.AuthSession.AuthContextClassRef);
        Assert.Equal(["pwd", "otp"], grant.AuthSession.AuthenticationMethodReferences!);
    }

    [Theory]
    [InlineData("https://upstream.example.com", "https://issuer.example.com", "https://upstream.example.com")]
    [InlineData(null, "https://issuer.example.com", "https://issuer.example.com")]
    public async Task ExchangedToken_NamesTheSignInsIdentityProvider(
        string? identityProvider, string issuer, string expected)
    {
        var subject = new SubjectTokenContext("alice", issuer, [Scopes.OpenId], null)
        {
            SessionId = TestSessionId,
            AuthenticationTime = TestAuthenticationTime,
            OriginalClientId = ClientId,
            IdentityProvider = identityProvider,
        };
        var (handler, _) = CreateHandlerWith(TokenExchangeTokenTypes.AccessToken, subject);

        var result = await handler.AuthorizeAsync(
            SingleIssuer.Tenant,
            ExchangeRequest(TokenExchangeTokenTypes.AccessToken),
            ClientWithAllowlist(TokenExchangeTokenTypes.AccessToken),
            Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.Equal(expected, grant.AuthSession.IdentityProvider);
    }

    [Fact]
    public async Task ChainedDelegation_PrependsExistingActChain()
    {
        var existingChain = new JsonObject { ["sub"] = "prev-actor" };
        var subject = new SubjectTokenContext("alice", null, [Scopes.OpenId], null) { SessionId = TestSessionId, AuthenticationTime = TestAuthenticationTime, Act = existingChain, OriginalClientId = ClientId };
        var actor = new SubjectTokenContext("svc-worker-7", null, null, null) { SessionId = TestSessionId, AuthenticationTime = TestAuthenticationTime, OriginalClientId = ClientId };
        const string actorWire = "actor.jwt";
        var (handler, resolverMock) = CreateHandlerWith(TokenExchangeTokenTypes.AccessToken, subject);
        resolverMock
            .Setup(r => r.ResolveAsync(TestTenant.Matched, It.IsAny<ClientInfo>(), It.IsAny<IClientInfoProvider>(), actorWire, It.IsAny<Uri>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(actor);
        var clientInfo = ClientWithAllowlist(TokenExchangeTokenTypes.AccessToken);
        var request = ExchangeRequest(TokenExchangeTokenTypes.AccessToken) with
        {
            ActorToken = actorWire,
            ActorTokenType = new Uri(TokenExchangeTokenTypes.AccessToken),
        };

        var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, request, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.Equal("svc-worker-7", grant.Context.Actor!["sub"]!.GetValue<string>());
        var nested = grant.Context.Actor["act"] as JsonObject;
        Assert.NotNull(nested);
        Assert.Equal("prev-actor", nested["sub"]!.GetValue<string>());
    }

    // Without an actor the token still acts for somebody else, so its act chain must survive.
    [Fact]
    public async Task ADelegatedSubjectToken_ExchangedWithoutAnActor_KeepsItsActChain()
    {
        var existingChain = new JsonObject
        {
            [IanaClaimTypes.Sub] = "current-actor",
            [IanaClaimTypes.Act] = new JsonObject { [IanaClaimTypes.Sub] = "prior-actor" },
        };
        var subject = new SubjectTokenContext("alice", null, [Scopes.OpenId], null)
        {
            SessionId = TestSessionId,
            AuthenticationTime = TestAuthenticationTime,
            Act = existingChain,
            OriginalClientId = ClientId,
        };
        var (handler, _) = CreateHandlerWith(TokenExchangeTokenTypes.AccessToken, subject);

        var result = await handler.AuthorizeAsync(
            SingleIssuer.Tenant,
            ExchangeRequest(TokenExchangeTokenTypes.AccessToken),
            ClientWithAllowlist(TokenExchangeTokenTypes.AccessToken),
            Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.True(JsonNode.DeepEquals(existingChain, grant.Context.Actor));
        Assert.NotSame(existingChain, grant.Context.Actor);
    }

    [Fact]
    public async Task ActorTokenWithoutType_Rejected()
    {
        var handler = CreateHandlerWithoutResolvers();
        var clientInfo = ClientWithAllowlist(TokenExchangeTokenTypes.AccessToken);
        var request = ExchangeRequest(TokenExchangeTokenTypes.AccessToken) with
        {
            ActorToken = "actor.jwt",
        };

        var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, request, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
        Assert.Contains("together", error.ErrorDescription);
    }

    [Fact]
    public async Task ActorTokenTypeWithoutToken_Rejected()
    {
        var handler = CreateHandlerWithoutResolvers();
        var clientInfo = ClientWithAllowlist(TokenExchangeTokenTypes.AccessToken);
        var request = ExchangeRequest(TokenExchangeTokenTypes.AccessToken) with
        {
            ActorTokenType = new Uri(TokenExchangeTokenTypes.AccessToken),
        };

        var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, request, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
        Assert.Contains("together", error.ErrorDescription);
    }

    [Theory]
    [InlineData(ErrorCodes.InvalidRequest, ErrorCodes.InvalidRequest)]
    [InlineData(ErrorCodes.InvalidGrant, ErrorCodes.InvalidRequest)]
    [InlineData(ErrorCodes.ServerError, ErrorCodes.ServerError)]
    [InlineData(ErrorCodes.TemporarilyUnavailable, ErrorCodes.TemporarilyUnavailable)]
    public async Task ActorResolverFailure_PropagatedWithPrefix(string resolverError, string expectedError)
    {
        // actor_token resolution failure is wrapped so the wire client can distinguish actor
        // problems from subject problems even though both map to invalid_request.
        var subject = new SubjectTokenContext("alice", null, [Scopes.OpenId], null) { SessionId = TestSessionId, AuthenticationTime = TestAuthenticationTime, OriginalClientId = ClientId };
        const string actorWire = "actor.jwt";
        var (handler, resolverMock) = CreateHandlerWith(TokenExchangeTokenTypes.AccessToken, subject);
        resolverMock
            .Setup(r => r.ResolveAsync(TestTenant.Matched, It.IsAny<ClientInfo>(), It.IsAny<IClientInfoProvider>(), actorWire, It.IsAny<Uri>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new OidcError(resolverError, "actor expired"));

        var clientInfo = ClientWithAllowlist(TokenExchangeTokenTypes.AccessToken);
        var request = ExchangeRequest(TokenExchangeTokenTypes.AccessToken) with
        {
            ActorToken = actorWire,
            ActorTokenType = new Uri(TokenExchangeTokenTypes.AccessToken),
        };

        var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, request, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(expectedError, error.Error);
        Assert.Contains("actor_token", error.ErrorDescription);
        Assert.Contains("actor expired", error.ErrorDescription);
    }

    // RFC 8693 section 2.2.2 requires invalid_request for a subject_token that is invalid or unacceptable. A
    // resolver that could not judge it (server_error, temporarily_unavailable) passes through unchanged.
    [Theory]
    [InlineData(ErrorCodes.InvalidRequest, ErrorCodes.InvalidRequest)]
    [InlineData(ErrorCodes.InvalidGrant, ErrorCodes.InvalidRequest)]
    [InlineData(ErrorCodes.ServerError, ErrorCodes.ServerError)]
    [InlineData(ErrorCodes.TemporarilyUnavailable, ErrorCodes.TemporarilyUnavailable)]
    public async Task ResolverFailure_Propagated(string resolverError, string expectedError)
    {
        var (handler, resolverMock) = CreateHandlerWithResolverMock(TokenExchangeTokenTypes.AccessToken);
        resolverMock
            .Setup(r => r.ResolveAsync(TestTenant.Matched, It.IsAny<ClientInfo>(), It.IsAny<IClientInfoProvider>(), SubjectTokenWire, It.IsAny<Uri>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new OidcError(resolverError, "subject expired"));
        var clientInfo = ClientWithAllowlist(TokenExchangeTokenTypes.AccessToken);
        var request = ExchangeRequest(TokenExchangeTokenTypes.AccessToken);

        var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, request, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(expectedError, error.Error);
        Assert.Contains(TokenRequest.Parameters.SubjectToken, error.ErrorDescription);
    }

    [Fact]
    public async Task ClientWithNullAllowlist_AcceptsAnyResolvedTokenType()
    {
        var ctx = new SubjectTokenContext(
            Subject: TestSubject, Issuer: null, Scope: null, AuthorizationDetails: null)
            { SessionId = TestSessionId, AuthenticationTime = TestAuthenticationTime, OriginalClientId = ClientId };
        var (handler, _) = CreateHandlerWith(TokenExchangeTokenTypes.IdToken, ctx);
        // A null allow list puts no constraint on the client.
        var clientInfo = ClientWithAllowlist(null);
        var request = ExchangeRequest(TokenExchangeTokenTypes.IdToken);

        var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, request, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.Equal(TestSubject, grant.AuthSession.Subject);
    }

    [Fact]
    public async Task RequestScope_OverridesSubjectScope()
    {
        var subjectScope = new[] { Scopes.OpenId, Scopes.Profile, Scopes.Email };
        var requestScope = new[] { Scopes.OpenId };
        var ctx = new SubjectTokenContext(
            Subject: TestSubject, Issuer: null, Scope: subjectScope, AuthorizationDetails: null)
            { SessionId = TestSessionId, AuthenticationTime = TestAuthenticationTime, OriginalClientId = ClientId };
        var (handler, _) = CreateHandlerWith(TokenExchangeTokenTypes.AccessToken, ctx);
        var clientInfo = ClientWithAllowlist(TokenExchangeTokenTypes.AccessToken);
        var request = ExchangeRequest(TokenExchangeTokenTypes.AccessToken) with { Scope = requestScope };

        var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, request, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.Equal(requestScope, grant.Context.Scope);
    }

    // An omitted scope falls back to the subject_token's, which ScopeValidator never sees, so it is filtered to
    // the requesting client's AllowedScopes.
    [Fact]
    public async Task InheritedSubjectScope_FilteredToRequestingClientAllowedScopes()
    {
        var ctx = new SubjectTokenContext(
            Subject: TestSubject, Issuer: null, Scope: [Scopes.OpenId, Scopes.Profile, "admin"], AuthorizationDetails: null)
            { SessionId = TestSessionId, AuthenticationTime = TestAuthenticationTime, OriginalClientId = ClientId };
        var (handler, _) = CreateHandlerWith(TokenExchangeTokenTypes.AccessToken, ctx);
        var clientInfo = new ClientInfo(ClientId)
        {
            TokenExchangeAllowedSubjectTokenTypes = [new Uri(TokenExchangeTokenTypes.AccessToken)],
            AllowedScopes = [Scopes.OpenId, Scopes.Profile],
        };
        var request = ExchangeRequest(TokenExchangeTokenTypes.AccessToken);

        var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, request, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.DoesNotContain("admin", grant.Context.Scope);
        Assert.Equal([Scopes.OpenId, Scopes.Profile], grant.Context.Scope);
    }

    // A null AllowedScopes means no restriction, so the filter must leave the inherited scope untouched.
    [Fact]
    public async Task InheritedSubjectScope_WithNullAllowedScopes_PassesThroughUnfiltered()
    {
        var ctx = new SubjectTokenContext(
            Subject: TestSubject, Issuer: null, Scope: [Scopes.OpenId, "admin"], AuthorizationDetails: null)
            { SessionId = TestSessionId, AuthenticationTime = TestAuthenticationTime, OriginalClientId = ClientId };
        var (handler, _) = CreateHandlerWith(TokenExchangeTokenTypes.AccessToken, ctx);
        var clientInfo = new ClientInfo(ClientId)
        {
            TokenExchangeAllowedSubjectTokenTypes = [new Uri(TokenExchangeTokenTypes.AccessToken)],
            AllowedScopes = null,
        };
        var request = ExchangeRequest(TokenExchangeTokenTypes.AccessToken);

        var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, request, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.Equal([Scopes.OpenId, "admin"], grant.Context.Scope);
    }

    // A requested scope is bound to the subject token's, so an exchange cannot amplify authority.
    [Fact]
    public async Task RequestScope_IntersectedWithSubjectScope_WhenSubjectCarriesScope()
    {
        var ctx = new SubjectTokenContext(
            Subject: TestSubject, Issuer: null, Scope: ["read"], AuthorizationDetails: null)
            { SessionId = TestSessionId, AuthenticationTime = TestAuthenticationTime, OriginalClientId = ClientId };
        var (handler, _) = CreateHandlerWith(TokenExchangeTokenTypes.AccessToken, ctx);
        var clientInfo = ClientWithAllowlist(TokenExchangeTokenTypes.AccessToken);
        var request = ExchangeRequest(TokenExchangeTokenTypes.AccessToken) with { Scope = ["read", "admin"] };

        var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, request, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.DoesNotContain("admin", grant.Context.Scope);
        Assert.Equal(["read"], grant.Context.Scope);
    }

    // An empty subject scope binds like any other: a token granted no scope is not traded for one with a scope.
    [Fact]
    public async Task RequestScope_BoundToAnEmptySubjectScope()
    {
        var ctx = new SubjectTokenContext(
            Subject: TestSubject, Issuer: null, Scope: [], AuthorizationDetails: null)
            { SessionId = TestSessionId, AuthenticationTime = TestAuthenticationTime, OriginalClientId = ClientId };
        var (handler, _) = CreateHandlerWith(TokenExchangeTokenTypes.AccessToken, ctx);
        var clientInfo = ClientWithAllowlist(TokenExchangeTokenTypes.AccessToken);
        var request = ExchangeRequest(TokenExchangeTokenTypes.AccessToken) with { Scope = ["api:read"] };

        var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, request, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.Empty(grant.Context.Scope);
    }

    // An RFC 8693 id_token subject carries no scope claim, which imposes no bound on the requested scope.
    [Fact]
    public async Task RequestScope_PreservedWhenSubjectTokenHasNoScope()
    {
        var ctx = new SubjectTokenContext(
            Subject: TestSubject, Issuer: null, Scope: null, AuthorizationDetails: null)
            { SessionId = TestSessionId, AuthenticationTime = TestAuthenticationTime, OriginalClientId = ClientId };
        var (handler, _) = CreateHandlerWith(TokenExchangeTokenTypes.AccessToken, ctx);
        var clientInfo = ClientWithAllowlist(TokenExchangeTokenTypes.AccessToken);
        var request = ExchangeRequest(TokenExchangeTokenTypes.AccessToken) with { Scope = ["api:read"] };

        var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, request, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.Equal(["api:read"], grant.Context.Scope);
    }

    [Fact]
    public async Task S1_SubjectToken_issued_to_different_client_rejected_by_default()
    {
        // Confused deputy: without a default refusal any client could exchange any leaked server-signed token.
        var subject = new SubjectTokenContext("alice", null, [Scopes.OpenId], null)
        {
            SessionId = TestSessionId, AuthenticationTime = TestAuthenticationTime,
            OriginalClientId = "client-A",
        };
        var (handler, _) = CreateHandlerWith(TokenExchangeTokenTypes.AccessToken, subject);
        var requestingClient = ClientWithAllowlist(TokenExchangeTokenTypes.AccessToken);
        var request = ExchangeRequest(TokenExchangeTokenTypes.AccessToken);

        var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, request, requestingClient, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
        Assert.Contains("issued to a different client", error.ErrorDescription, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task S1_SubjectToken_with_undeterminable_origin_rejected_by_default()
    {
        // A token hiding its issuing client must be refused, not skipped: it would otherwise clear the guard that a
        // token naming another client fails.
        var subject = new SubjectTokenContext("alice", null, [Scopes.OpenId], null)
        {
            SessionId = TestSessionId, AuthenticationTime = TestAuthenticationTime,
            OriginalClientId = null,
        };
        var (handler, _) = CreateHandlerWith(TokenExchangeTokenTypes.AccessToken, subject);
        var requestingClient = ClientWithAllowlist(TokenExchangeTokenTypes.AccessToken);
        var request = ExchangeRequest(TokenExchangeTokenTypes.AccessToken);

        var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, request, requestingClient, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
        Assert.Contains("could not be determined", error.ErrorDescription, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task S1_SubjectToken_with_undeterminable_origin_allowed_when_client_opted_in()
    {
        // The opt-out covers both shapes the guard refuses: a token issued to another client, and one
        // whose issuer cannot be read at all. A broker trusted with the first is trusted with the second.
        var subject = new SubjectTokenContext("alice", null, [Scopes.OpenId], null)
        {
            SessionId = TestSessionId, AuthenticationTime = TestAuthenticationTime,
            OriginalClientId = null,
        };
        var (handler, _) = CreateHandlerWith(TokenExchangeTokenTypes.AccessToken, subject);
        var brokerClient = new ClientInfo(ClientId)
        {
            TokenExchangeAllowedSubjectTokenTypes = [new Uri(TokenExchangeTokenTypes.AccessToken)],
            CrossClientSubjectTokenExchange = CrossClientSubjectTokenExchange.Any,
        };
        var request = ExchangeRequest(TokenExchangeTokenTypes.AccessToken);

        var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, request, brokerClient, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.Equal("alice", grant.AuthSession.Subject);
    }

    [Fact]
    public async Task S1_SubjectToken_cross_client_allowed_when_client_opted_in()
    {
        var subject = new SubjectTokenContext("alice", null, [Scopes.OpenId], null)
        {
            SessionId = TestSessionId, AuthenticationTime = TestAuthenticationTime,
            OriginalClientId = "client-A",
        };
        var (handler, _) = CreateHandlerWith(TokenExchangeTokenTypes.AccessToken, subject);
        var brokerClient = new ClientInfo(ClientId)
        {
            TokenExchangeAllowedSubjectTokenTypes = [new Uri(TokenExchangeTokenTypes.AccessToken)],
            CrossClientSubjectTokenExchange = CrossClientSubjectTokenExchange.Any,
        };
        var request = ExchangeRequest(TokenExchangeTokenTypes.AccessToken);

        var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, request, brokerClient, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.Equal("alice", grant.AuthSession.Subject);
    }

    [Fact]
    public async Task S1_SubjectToken_same_client_accepted_without_opt_in()
    {
        var subject = new SubjectTokenContext("alice", null, [Scopes.OpenId], null)
        {
            SessionId = TestSessionId, AuthenticationTime = TestAuthenticationTime,
            OriginalClientId = ClientId,
        };
        var (handler, _) = CreateHandlerWith(TokenExchangeTokenTypes.AccessToken, subject);
        var requestingClient = ClientWithAllowlist(TokenExchangeTokenTypes.AccessToken);
        var request = ExchangeRequest(TokenExchangeTokenTypes.AccessToken);

        var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, request, requestingClient, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.Equal("alice", grant.AuthSession.Subject);
    }

    [Fact]
    public async Task S1_second_ForwardedAD_not_in_requesting_client_allowlist_rejected()
    {
        // Without this check one client's authorization_details would flow into a client never authorized for those
        // types.
        var ad = new JsonArray(new JsonObject { ["type"] = "payment_initiation" });
        var subject = new SubjectTokenContext("alice", null, [Scopes.OpenId], ad)
        {
            SessionId = TestSessionId, AuthenticationTime = TestAuthenticationTime,
            OriginalClientId = ClientId,
        };
        var (handler, _) = CreateHandlerWith(TokenExchangeTokenTypes.AccessToken, subject);
        var clientWithDifferentAllowlist = new ClientInfo(ClientId)
        {
            TokenExchangeAllowedSubjectTokenTypes = [new Uri(TokenExchangeTokenTypes.AccessToken)],
            AuthorizationDetailsTypes = ["account_information"],
        };
        var request = ExchangeRequest(TokenExchangeTokenTypes.AccessToken);

        var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, request, clientWithDifferentAllowlist, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
        Assert.Contains("payment_initiation", error.ErrorDescription);
    }

    [Fact]
    public async Task S2_Audience_parameter_propagates_when_allowlisted()
    {
        var subject = new SubjectTokenContext("alice", null, [Scopes.OpenId], null)
        {
            SessionId = TestSessionId, AuthenticationTime = TestAuthenticationTime,
            OriginalClientId = ClientId,
        };
        var (handler, _) = CreateHandlerWith(TokenExchangeTokenTypes.AccessToken, subject);
        var clientInfo = ClientWithAllowlist(TokenExchangeTokenTypes.AccessToken);
        // Default-deny: the requested audiences must be on the client's audience allowlist.
        clientInfo.TokenExchangeAllowedAudiences = ["https://api1.example.com", "https://api2.example.com"];
        var request = ExchangeRequest(TokenExchangeTokenTypes.AccessToken) with
        {
            Audiences = ["https://api1.example.com", "https://api2.example.com"],
        };

        var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, request, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.Equal(request.Audiences, grant.Context.Audiences);
    }

    [Fact]
    public async Task Audience_rejected_when_client_has_no_allowlist()
    {
        // Default-deny: without an explicit audience allow list a client could mint a token for any target it names.
        var subject = new SubjectTokenContext("alice", null, [Scopes.OpenId], null)
        {
            SessionId = TestSessionId, AuthenticationTime = TestAuthenticationTime,
            OriginalClientId = ClientId,
        };
        var (handler, _) = CreateHandlerWith(TokenExchangeTokenTypes.AccessToken, subject);
        var clientInfo = ClientWithAllowlist(TokenExchangeTokenTypes.AccessToken);
        var request = ExchangeRequest(TokenExchangeTokenTypes.AccessToken) with
        {
            Audiences = ["https://victim.example.com"],
        };

        var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, request, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidTarget, error.Error);
    }

    [Fact]
    public async Task Audience_rejected_when_not_in_allowlist()
    {
        var subject = new SubjectTokenContext("alice", null, [Scopes.OpenId], null)
        {
            SessionId = TestSessionId, AuthenticationTime = TestAuthenticationTime,
            OriginalClientId = ClientId,
        };
        var (handler, _) = CreateHandlerWith(TokenExchangeTokenTypes.AccessToken, subject);
        var clientInfo = ClientWithAllowlist(TokenExchangeTokenTypes.AccessToken);
        clientInfo.TokenExchangeAllowedAudiences = ["https://api1.example.com"];
        var request = ExchangeRequest(TokenExchangeTokenTypes.AccessToken) with
        {
            // One allowlisted, two not - the whole request must be rejected and EVERY disallowed
            // audience reported, so the client can fix them all in one round-trip.
            Audiences = ["https://api1.example.com", "https://api2.example.com", "https://api3.example.com"],
        };

        var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, request, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidTarget, error.Error);
        Assert.Contains("api2.example.com", error.ErrorDescription);
        Assert.Contains("api3.example.com", error.ErrorDescription);
        Assert.DoesNotContain("api1.example.com", error.ErrorDescription);
    }

    [Fact]
    public async Task Resource_rejected_when_not_in_declared_audience_allowlist()
    {
        // RFC 8707 resource lands in aud like RFC 8693 audience, so renaming the parameter must not escape the
        // audience restriction.
        var subject = new SubjectTokenContext("alice", null, [Scopes.OpenId], null)
        {
            SessionId = TestSessionId, AuthenticationTime = TestAuthenticationTime,
            OriginalClientId = ClientId,
        };
        var (handler, _) = CreateHandlerWith(TokenExchangeTokenTypes.AccessToken, subject);
        var clientInfo = ClientWithAllowlist(TokenExchangeTokenTypes.AccessToken);
        clientInfo.TokenExchangeAllowedAudiences = ["https://api1.example.com"];
        var request = ExchangeRequest(TokenExchangeTokenTypes.AccessToken) with
        {
            Resources = [new Uri("https://api2.example.com")],
        };

        var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, request, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidTarget, error.Error);
        Assert.Contains("api2.example.com", error.ErrorDescription);
    }

    [Fact]
    public async Task Resource_and_audience_propagate_when_both_in_declared_allowlist()
    {
        var subject = new SubjectTokenContext("alice", null, [Scopes.OpenId], null)
        {
            SessionId = TestSessionId, AuthenticationTime = TestAuthenticationTime,
            OriginalClientId = ClientId,
        };
        var (handler, _) = CreateHandlerWith(TokenExchangeTokenTypes.AccessToken, subject);
        var clientInfo = ClientWithAllowlist(TokenExchangeTokenTypes.AccessToken);
        clientInfo.TokenExchangeAllowedAudiences = ["https://api1.example.com", "https://api2.example.com"];
        var request = ExchangeRequest(TokenExchangeTokenTypes.AccessToken) with
        {
            Audiences = ["https://api1.example.com"],
            Resources = [new Uri("https://api2.example.com")],
        };

        var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, request, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.Equal(request.Audiences, grant.Context.Audiences);
        Assert.Equal(request.Resources, grant.Context.Resources);
    }

    [Fact]
    public async Task S2_Resource_parameter_propagates_to_AuthorizationContext()
    {
        var subject = new SubjectTokenContext("alice", null, [Scopes.OpenId], null)
        {
            SessionId = TestSessionId, AuthenticationTime = TestAuthenticationTime,
            OriginalClientId = ClientId,
        };
        var (handler, _) = CreateHandlerWith(TokenExchangeTokenTypes.AccessToken, subject);
        var clientInfo = ClientWithAllowlist(TokenExchangeTokenTypes.AccessToken);
        var request = ExchangeRequest(TokenExchangeTokenTypes.AccessToken) with
        {
            Resources = [new Uri("https://api.example.com")],
        };

        var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, request, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.NotNull(grant.Context.Resources);
        Assert.Single(grant.Context.Resources);
        Assert.Equal(request.Resources[0], grant.Context.Resources[0]);
    }

    [Fact]
    public async Task S2_RequestedTokenType_other_than_access_token_rejected_explicitly()
    {
        // Rejected rather than silently downgraded: the client would assume it got the type it asked for.
        var subject = new SubjectTokenContext("alice", null, [Scopes.OpenId], null)
        {
            SessionId = TestSessionId, AuthenticationTime = TestAuthenticationTime,
            OriginalClientId = ClientId,
        };
        var (handler, _) = CreateHandlerWith(TokenExchangeTokenTypes.AccessToken, subject);
        var clientInfo = ClientWithAllowlist(TokenExchangeTokenTypes.AccessToken);
        var request = ExchangeRequest(TokenExchangeTokenTypes.AccessToken) with
        {
            RequestedTokenType = TokenExchangeTokenTypes.IdToken,
        };

        var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, request, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
        Assert.Contains("requested_token_type", error.ErrorDescription);
    }

    [Fact]
    public async Task C3_ActorTokenType_not_in_allowlist_rejected_same_as_subject()
    {
        // The subject token type allow list applies to actor tokens too.
        var subject = new SubjectTokenContext("alice", null, [Scopes.OpenId], null)
        {
            SessionId = TestSessionId, AuthenticationTime = TestAuthenticationTime,
            OriginalClientId = ClientId,
        };
        const string actorWire = "actor.jwt";
        var actor = new SubjectTokenContext("svc-worker", null, null, null)
        {
            SessionId = TestSessionId, AuthenticationTime = TestAuthenticationTime,
            OriginalClientId = ClientId,
        };
        var (handler, resolverMock) = CreateHandlerWith(TokenExchangeTokenTypes.IdToken, subject);
        resolverMock
            .Setup(r => r.ResolveAsync(TestTenant.Matched, It.IsAny<ClientInfo>(), It.IsAny<IClientInfoProvider>(), actorWire, It.IsAny<Uri>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(actor);

        var clientInfo = new ClientInfo(ClientId)
        {
            TokenExchangeAllowedSubjectTokenTypes = [new Uri(TokenExchangeTokenTypes.IdToken)],
        };
        var request = ExchangeRequest(TokenExchangeTokenTypes.IdToken) with
        {
            ActorToken = actorWire,
            ActorTokenType = new Uri(TokenExchangeTokenTypes.AccessToken),
        };

        var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, request, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
        Assert.Contains("allow list", error.ErrorDescription, StringComparison.OrdinalIgnoreCase);
    }

    private static (TokenExchangeGrantHandler Handler, Mock<ISubjectTokenResolver> ResolverMock) CreateHandlerWith(
        string tokenType, SubjectTokenContext resolvedContext)
    {
        var (handler, resolverMock) = CreateHandlerWithResolverMock(tokenType);
        resolverMock
            .Setup(r => r.ResolveAsync(TestTenant.Matched, It.IsAny<ClientInfo>(), It.IsAny<IClientInfoProvider>(), SubjectTokenWire, It.IsAny<Uri>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(resolvedContext);
        return (handler, resolverMock);
    }

    private static (TokenExchangeGrantHandler Handler, Mock<ISubjectTokenResolver> ResolverMock)
        CreateHandlerWithResolverMock(string tokenType)
    {
        var resolverMock = new Mock<ISubjectTokenResolver>(MockBehavior.Strict);

        var services = new ServiceCollection();
        services.AddKeyedSingleton(tokenType, resolverMock.Object);
        var sp = services.BuildServiceProvider();

        var handler = new TokenExchangeGrantHandler(sp);
        return (handler, resolverMock);
    }

    private static TokenExchangeGrantHandler CreateHandlerWithoutResolvers()
    {
        var sp = new ServiceCollection().BuildServiceProvider();
        return new TokenExchangeGrantHandler(sp);
    }

    private static ClientInfo ClientWithAllowlist(params string[]? allowlist) =>
        new(ClientId) { TokenExchangeAllowedSubjectTokenTypes = allowlist?.Select(type => new Uri(type)).ToArray() };

    private static TokenRequest ExchangeRequest(string subjectTokenType) => new()
    {
        GrantType = GrantTypes.TokenExchange,
        SubjectToken = SubjectTokenWire,
        SubjectTokenType = subjectTokenType is null ? null : new Uri(subjectTokenType),
    };
}
