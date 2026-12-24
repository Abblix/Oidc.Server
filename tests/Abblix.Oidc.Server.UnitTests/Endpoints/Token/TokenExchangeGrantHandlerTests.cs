// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Token.Grants;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.RandomGenerators;
using Abblix.Oidc.Server.Features.TokenExchange;
using Abblix.Oidc.Server.Model;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Token;

/// <summary>
/// Unit tests for <see cref="TokenExchangeGrantHandler"/> -- RFC 8693 Token Exchange. After slice 2
/// the handler dispatches per-format subject token validation through keyed
/// <see cref="ISubjectTokenResolver"/> registrations; these tests stub the resolver via
/// in-memory DI and assert the handler's pipeline (allowlist, actor rejection, dispatch,
/// grant assembly) without involving JWT validation.
/// </summary>
public class TokenExchangeGrantHandlerTests
{
    private const string ClientId = "test-client";
    private const string SubjectTokenWire = "header.payload.signature";
    private const string TestSubject = "user-7";
    private const string TestSessionId = "test-session";

    private readonly Mock<ISessionIdGenerator> _sessionIdGenerator = new(MockBehavior.Strict);
    private readonly FakeTimeProvider _timeProvider = new();

    public TokenExchangeGrantHandlerTests()
    {
        _sessionIdGenerator.Setup(g => g.GenerateSessionId()).Returns(TestSessionId);
    }

    /// <summary>
    /// RFC 8693 §2.1 / RFC 6749 §5.2: a request without subject_token or subject_token_type is the
    /// caller's protocol error and yields invalid_request - previously it threw and surfaced as
    /// HTTP 500.
    /// </summary>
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
            SubjectTokenType = subjectTokenType,
        };

        var result = await handler.AuthorizeAsync(request, ClientWithAllowlist(null), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
    }

    [Fact]
    public async Task ValidSubjectToken_DispatchedToTypedResolver_ReturnsAuthorizedGrant()
    {
        var ctx = new SubjectTokenContext(
            Subject: TestSubject, Issuer: "https://issuer", Scope: ["openid"], AuthorizationDetails: null)
            { OriginalClientId = ClientId };
        var (handler, _) = CreateHandlerWith(TokenExchangeTokenTypes.AccessToken, ctx);
        var clientInfo = ClientWithAllowlist(TokenExchangeTokenTypes.AccessToken);
        var request = ExchangeRequest(TokenExchangeTokenTypes.AccessToken);

        var result = await handler.AuthorizeAsync(request, clientInfo, TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.Equal(TestSubject, grant.AuthSession.Subject);
        Assert.Equal(ClientId, grant.Context.ClientId);
    }

    /// <summary>
    /// The exchanged token names the sign-in the subject_token came from, and its issuer where it states none.
    /// </summary>
    [Theory]
    [InlineData("local", "https://issuer", "local")]
    [InlineData(null, "https://issuer", "https://issuer")]
    [InlineData(null, null, "self")]
    public async Task SubjectTokenIdentityProvider_CarriedIntoTheSession(
        string? identityProvider, string? issuer, string expected)
    {
        var ctx = new SubjectTokenContext(
            Subject: TestSubject, Issuer: issuer, Scope: null, AuthorizationDetails: null)
            { OriginalClientId = ClientId, IdentityProvider = identityProvider };
        var (handler, _) = CreateHandlerWith(TokenExchangeTokenTypes.AccessToken, ctx);

        var result = await handler.AuthorizeAsync(
            ExchangeRequest(TokenExchangeTokenTypes.AccessToken),
            ClientWithAllowlist(TokenExchangeTokenTypes.AccessToken),
            TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.Equal(expected, grant.AuthSession.IdentityProvider);
    }

    [Fact]
    public async Task SubjectTokenAuthorizationDetails_ForwardedToContext_ByteExact()
    {
        const string adWire = """[{"type":"payment_initiation","actions":["initiate"]}]""";
        var adNode = (JsonArray)JsonNode.Parse(adWire)!;
        var ctx = new SubjectTokenContext(
            Subject: TestSubject, Issuer: null, Scope: null, AuthorizationDetails: adNode)
            { OriginalClientId = ClientId };
        var (handler, _) = CreateHandlerWith(TokenExchangeTokenTypes.AccessToken, ctx);
        var clientInfo = ClientWithAllowlist(TokenExchangeTokenTypes.AccessToken);
        var request = ExchangeRequest(TokenExchangeTokenTypes.AccessToken);

        var result = await handler.AuthorizeAsync(request, clientInfo, TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.NotNull(grant.Context.AuthorizationDetails);
        Assert.Equal(adWire, grant.Context.AuthorizationDetails!.ToJsonString());
    }

    [Fact]
    public async Task UnregisteredSubjectTokenType_RejectsWithInvalidRequest()
    {
        // No resolver registered for the request's type. ALLOWLIST is null so the per-client
        // check passes through, but the keyed lookup at the resolver step fails.
        var handler = CreateHandlerWithoutResolvers();
        var clientInfo = ClientWithAllowlist(null);
        var request = ExchangeRequest("urn:ietf:params:oauth:token-type:saml2");

        var result = await handler.AuthorizeAsync(request, clientInfo, TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
        Assert.Contains("saml2", error.ErrorDescription);
        Assert.Contains("not supported", error.ErrorDescription);
    }

    [Fact]
    public async Task EmptyAllowlist_RejectsEveryRequest()
    {
        var handler = CreateHandlerWithoutResolvers();
        var clientInfo = ClientWithAllowlist();  // empty -> deny-all
        var request = ExchangeRequest(TokenExchangeTokenTypes.AccessToken);

        var result = await handler.AuthorizeAsync(request, clientInfo, TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
        Assert.Contains("not permitted", error.ErrorDescription);
    }

    [Fact]
    public async Task SubjectTokenTypeNotInAllowlist_Rejected()
    {
        var handler = CreateHandlerWithoutResolvers();
        var clientInfo = ClientWithAllowlist(TokenExchangeTokenTypes.IdToken);  // only id_token allowed
        var request = ExchangeRequest(TokenExchangeTokenTypes.AccessToken);

        var result = await handler.AuthorizeAsync(request, clientInfo, TestContext.Current.CancellationToken);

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
            OriginalClientId = ClientId,
            GrantId = grantId,
        };
        var (handler, _) = CreateHandlerWith(TokenExchangeTokenTypes.AccessToken, subject);

        var result = await handler.AuthorizeAsync(
            ExchangeRequest(TokenExchangeTokenTypes.AccessToken),
            ClientWithAllowlist(TokenExchangeTokenTypes.AccessToken),
            TestContext.Current.CancellationToken);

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
            OriginalClientId = ClientId,
            GrantId = grantId,
            ExpiresAt = subjectExpiresAt,
        };
        var (handler, _) = CreateHandlerWith(TokenExchangeTokenTypes.AccessToken, subject);

        var result = await handler.AuthorizeAsync(
            ExchangeRequest(TokenExchangeTokenTypes.AccessToken),
            ClientWithAllowlist(TokenExchangeTokenTypes.AccessToken),
            TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.Equal(subjectExpiresAt, grant.ExpiresNoLaterThan);
    }

    // Revoking the end user's session must reach a delegated token too.
    [Fact]
    public async Task ExchangedToken_BelongsToTheSubjectTokensSession_NotTheActors()
    {
        const string subjectSession = "subject-session";
        var subject = new SubjectTokenContext("alice", null, [Scopes.OpenId], null)
            { SessionId = subjectSession, OriginalClientId = ClientId };
        var actor = new SubjectTokenContext("svc-worker-7", null, null, null)
            { SessionId = "actor-session", OriginalClientId = ClientId };
        const string actorWire = "actor.jwt";
        var (handler, resolverMock) = CreateHandlerWith(TokenExchangeTokenTypes.AccessToken, subject);
        resolverMock
            .Setup(r => r.ResolveAsync(actorWire, It.IsAny<CancellationToken>()))
            .ReturnsAsync(actor);
        var request = ExchangeRequest(TokenExchangeTokenTypes.AccessToken) with
        {
            ActorToken = actorWire,
            ActorTokenType = TokenExchangeTokenTypes.AccessToken,
        };

        var result = await handler.AuthorizeAsync(
            request, ClientWithAllowlist(TokenExchangeTokenTypes.AccessToken), TestContext.Current.CancellationToken);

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
            AuthenticationTime = subjectSignedInAt,
            AuthContextClassRef = "urn:example:acr:subject",
            AuthenticationMethodReferences = ["pwd", "otp"],
            OriginalClientId = ClientId,
        };
        var actor = new SubjectTokenContext("svc-worker-7", null, null, null)
        {
            AuthenticationTime = subjectSignedInAt.AddHours(1),
            AuthContextClassRef = "urn:example:acr:actor",
            AuthenticationMethodReferences = ["hwk"],
            OriginalClientId = ClientId,
        };
        const string actorWire = "actor.jwt";
        var (handler, resolverMock) = CreateHandlerWith(TokenExchangeTokenTypes.AccessToken, subject);
        resolverMock
            .Setup(r => r.ResolveAsync(actorWire, It.IsAny<CancellationToken>()))
            .ReturnsAsync(actor);
        var request = ExchangeRequest(TokenExchangeTokenTypes.AccessToken) with
        {
            ActorToken = actorWire,
            ActorTokenType = TokenExchangeTokenTypes.AccessToken,
        };

        var result = await handler.AuthorizeAsync(
            request, ClientWithAllowlist(TokenExchangeTokenTypes.AccessToken), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.Equal(subjectSignedInAt, grant.AuthSession.AuthenticationTime);
        Assert.Equal("urn:example:acr:subject", grant.AuthSession.AuthContextClassRef);
        Assert.Equal(["pwd", "otp"], grant.AuthSession.AuthenticationMethodReferences!);
    }

    // A host's own resolver may name no session, and the exchanged token then has one of its own.
    [Fact]
    public async Task ASubjectTokenNamingNoSession_StartsOneAtTheExchange()
    {
        var subject = new SubjectTokenContext("alice", null, [Scopes.OpenId], null) { OriginalClientId = ClientId };
        var (handler, _) = CreateHandlerWith(TokenExchangeTokenTypes.AccessToken, subject);

        var result = await handler.AuthorizeAsync(
            ExchangeRequest(TokenExchangeTokenTypes.AccessToken),
            ClientWithAllowlist(TokenExchangeTokenTypes.AccessToken),
            TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.Equal(TestSessionId, grant.AuthSession.SessionId);
        Assert.Equal(_timeProvider.GetUtcNow(), grant.AuthSession.AuthenticationTime);
    }

    [Fact]
    public async Task DelegationFlow_BuildsActClaimWithActorSubject()
    {
        // Single-hop delegation: subject_token has no prior act chain. Result: act = { sub: <actor> }.
        var subject = new SubjectTokenContext("alice", null, ["openid"], null) { OriginalClientId = ClientId };
        var actor = new SubjectTokenContext("svc-worker-7", null, null, null) { OriginalClientId = ClientId };
        const string actorWire = "actor.jwt";
        var (handler, resolverMock) = CreateHandlerWith(TokenExchangeTokenTypes.AccessToken, subject);
        resolverMock
            .Setup(r => r.ResolveAsync(actorWire, It.IsAny<CancellationToken>()))
            .ReturnsAsync(actor);
        var clientInfo = ClientWithAllowlist(TokenExchangeTokenTypes.AccessToken);
        var request = ExchangeRequest(TokenExchangeTokenTypes.AccessToken) with
        {
            ActorToken = actorWire,
            ActorTokenType = TokenExchangeTokenTypes.AccessToken,
        };

        var result = await handler.AuthorizeAsync(request, clientInfo, TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.Equal("alice", grant.AuthSession.Subject);
        Assert.NotNull(grant.Context.Actor);
        Assert.Equal("svc-worker-7", grant.Context.Actor!["sub"]!.GetValue<string>());
        Assert.Null(grant.Context.Actor["act"]);
    }

    [Fact]
    public async Task ChainedDelegation_PrependsExistingActChain()
    {
        // Subject_token already carries an act chain: { sub: prev-actor }. New actor wraps it:
        // result act = { sub: new-actor, act: { sub: prev-actor } }.
        var existingChain = new JsonObject { ["sub"] = "prev-actor" };
        var subject = new SubjectTokenContext("alice", null, ["openid"], null) { Act = existingChain, OriginalClientId = ClientId };
        var actor = new SubjectTokenContext("svc-worker-7", null, null, null) { OriginalClientId = ClientId };
        const string actorWire = "actor.jwt";
        var (handler, resolverMock) = CreateHandlerWith(TokenExchangeTokenTypes.AccessToken, subject);
        resolverMock
            .Setup(r => r.ResolveAsync(actorWire, It.IsAny<CancellationToken>()))
            .ReturnsAsync(actor);
        var clientInfo = ClientWithAllowlist(TokenExchangeTokenTypes.AccessToken);
        var request = ExchangeRequest(TokenExchangeTokenTypes.AccessToken) with
        {
            ActorToken = actorWire,
            ActorTokenType = TokenExchangeTokenTypes.AccessToken,
        };

        var result = await handler.AuthorizeAsync(request, clientInfo, TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.Equal("svc-worker-7", grant.Context.Actor!["sub"]!.GetValue<string>());
        var nested = grant.Context.Actor["act"] as JsonObject;
        Assert.NotNull(nested);
        Assert.Equal("prev-actor", nested!["sub"]!.GetValue<string>());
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
            Act = existingChain,
            OriginalClientId = ClientId,
        };
        var (handler, _) = CreateHandlerWith(TokenExchangeTokenTypes.AccessToken, subject);

        var result = await handler.AuthorizeAsync(
            ExchangeRequest(TokenExchangeTokenTypes.AccessToken),
            ClientWithAllowlist(TokenExchangeTokenTypes.AccessToken),
            TestContext.Current.CancellationToken);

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
            ActorToken = "actor.jwt",  // type missing
        };

        var result = await handler.AuthorizeAsync(request, clientInfo, TestContext.Current.CancellationToken);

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
            ActorTokenType = TokenExchangeTokenTypes.AccessToken,  // value missing
        };

        var result = await handler.AuthorizeAsync(request, clientInfo, TestContext.Current.CancellationToken);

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
        var subject = new SubjectTokenContext("alice", null, ["openid"], null) { OriginalClientId = ClientId };
        const string actorWire = "actor.jwt";
        var (handler, resolverMock) = CreateHandlerWith(TokenExchangeTokenTypes.AccessToken, subject);
        resolverMock
            .Setup(r => r.ResolveAsync(actorWire, It.IsAny<CancellationToken>()))
            .ReturnsAsync(new OidcError(resolverError, "actor expired"));

        var clientInfo = ClientWithAllowlist(TokenExchangeTokenTypes.AccessToken);
        var request = ExchangeRequest(TokenExchangeTokenTypes.AccessToken) with
        {
            ActorToken = actorWire,
            ActorTokenType = TokenExchangeTokenTypes.AccessToken,
        };

        var result = await handler.AuthorizeAsync(request, clientInfo, TestContext.Current.CancellationToken);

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
            .Setup(r => r.ResolveAsync(SubjectTokenWire, It.IsAny<CancellationToken>()))
            .ReturnsAsync(new OidcError(resolverError, "subject expired"));
        var clientInfo = ClientWithAllowlist(TokenExchangeTokenTypes.AccessToken);
        var request = ExchangeRequest(TokenExchangeTokenTypes.AccessToken);

        var result = await handler.AuthorizeAsync(request, clientInfo, TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(expectedError, error.Error);
        Assert.StartsWith(TokenRequest.Parameters.SubjectToken, error.ErrorDescription, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ClientWithNullAllowlist_AcceptsAnyResolvedTokenType()
    {
        var ctx = new SubjectTokenContext(
            Subject: TestSubject, Issuer: null, Scope: null, AuthorizationDetails: null)
            { OriginalClientId = ClientId };
        var (handler, _) = CreateHandlerWith(TokenExchangeTokenTypes.IdToken, ctx);
        var clientInfo = ClientWithAllowlist(null);  // tri-state: no constraint
        var request = ExchangeRequest(TokenExchangeTokenTypes.IdToken);

        var result = await handler.AuthorizeAsync(request, clientInfo, TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.Equal(TestSubject, grant.AuthSession.Subject);
    }

    [Fact]
    public async Task RequestScope_OverridesSubjectScope()
    {
        var subjectScope = new[] { "openid", "profile", "email" };
        var requestScope = new[] { "openid" };  // narrow to one
        var ctx = new SubjectTokenContext(
            Subject: TestSubject, Issuer: null, Scope: subjectScope, AuthorizationDetails: null)
            { OriginalClientId = ClientId };
        var (handler, _) = CreateHandlerWith(TokenExchangeTokenTypes.AccessToken, ctx);
        var clientInfo = ClientWithAllowlist(TokenExchangeTokenTypes.AccessToken);
        var request = ExchangeRequest(TokenExchangeTokenTypes.AccessToken) with { Scope = requestScope };

        var result = await handler.AuthorizeAsync(request, clientInfo, TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.Equal(requestScope, grant.Context.Scope);
    }

    /// <summary>
    /// 2b: when the request omits scope, the handler falls back to the subject_token's scope. The
    /// explicit request.Scope path is gated against the requesting client's AllowedScopes by
    /// ScopeValidator in the token pipeline, but the fallback path is not - so an inherited scope the
    /// broker client was never registered for must be filtered out rather than leaking into the token.
    /// </summary>
    [Fact]
    public async Task InheritedSubjectScope_FilteredToRequestingClientAllowedScopes()
    {
        var ctx = new SubjectTokenContext(
            Subject: TestSubject, Issuer: null, Scope: ["openid", "profile", "admin"], AuthorizationDetails: null)
            { OriginalClientId = ClientId };
        var (handler, _) = CreateHandlerWith(TokenExchangeTokenTypes.AccessToken, ctx);
        var clientInfo = new ClientInfo(ClientId)
        {
            TokenExchangeAllowedSubjectTokenTypes = [TokenExchangeTokenTypes.AccessToken],
            AllowedScopes = ["openid", "profile"], // NOT registered for "admin"
        };
        var request = ExchangeRequest(TokenExchangeTokenTypes.AccessToken); // no explicit scope -> fallback

        var result = await handler.AuthorizeAsync(request, clientInfo, TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.DoesNotContain("admin", grant.Context.Scope);
        Assert.Equal(["openid", "profile"], grant.Context.Scope);
    }

    /// <summary>
    /// Companion to <see cref="InheritedSubjectScope_FilteredToRequestingClientAllowedScopes"/>: a null
    /// (tri-state "no per-client restriction") AllowedScopes leaves the inherited scope untouched,
    /// matching ScopeManager.Validate's treatment of the explicit path. Locks that the 2b filter does
    /// not over-restrict clients that intentionally run without a scope allow-list.
    /// </summary>
    [Fact]
    public async Task InheritedSubjectScope_WithNullAllowedScopes_PassesThroughUnfiltered()
    {
        var ctx = new SubjectTokenContext(
            Subject: TestSubject, Issuer: null, Scope: ["openid", "admin"], AuthorizationDetails: null)
            { OriginalClientId = ClientId };
        var (handler, _) = CreateHandlerWith(TokenExchangeTokenTypes.AccessToken, ctx);
        var clientInfo = new ClientInfo(ClientId)
        {
            TokenExchangeAllowedSubjectTokenTypes = [TokenExchangeTokenTypes.AccessToken],
            AllowedScopes = null, // no per-client restriction
        };
        var request = ExchangeRequest(TokenExchangeTokenTypes.AccessToken);

        var result = await handler.AuthorizeAsync(request, clientInfo, TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.Equal(["openid", "admin"], grant.Context.Scope);
    }

    /// <summary>
    /// 2a: when the subject_token carries a scope, an explicitly requested scope is bound to it, so an
    /// exchange cannot amplify authority beyond the presented token (least-privilege). Here the client
    /// asks for "read admin" against a subject token that only holds "read", or no scope at all.
    /// </summary>
    [Theory]
    [InlineData("read")]
    [InlineData]
    public async Task RequestScope_IntersectedWithSubjectScope_WhenSubjectCarriesScope(params string[] subjectScope)
    {
        var ctx = new SubjectTokenContext(
            Subject: TestSubject, Issuer: null, Scope: subjectScope, AuthorizationDetails: null)
            { OriginalClientId = ClientId };
        var (handler, _) = CreateHandlerWith(TokenExchangeTokenTypes.AccessToken, ctx);
        var clientInfo = ClientWithAllowlist(TokenExchangeTokenTypes.AccessToken);
        var request = ExchangeRequest(TokenExchangeTokenTypes.AccessToken) with { Scope = ["read", "admin"] };

        var result = await handler.AuthorizeAsync(request, clientInfo, TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.Equal(subjectScope, grant.Context.Scope);
    }

    /// <summary>
    /// 2a must not break the RFC 8693 id_token → access_token scenario: an id_token subject token carries
    /// no scope claim, which imposes no scope upper bound, so an explicitly requested scope passes through
    /// unchanged instead of being intersected down to nothing.
    /// </summary>
    [Fact]
    public async Task RequestScope_PreservedWhenSubjectTokenHasNoScope()
    {
        var ctx = new SubjectTokenContext(
            Subject: TestSubject, Issuer: null, Scope: null, AuthorizationDetails: null)
            { OriginalClientId = ClientId };
        var (handler, _) = CreateHandlerWith(TokenExchangeTokenTypes.AccessToken, ctx);
        var clientInfo = ClientWithAllowlist(TokenExchangeTokenTypes.AccessToken);
        var request = ExchangeRequest(TokenExchangeTokenTypes.AccessToken) with { Scope = ["api:read"] };

        var result = await handler.AuthorizeAsync(request, clientInfo, TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.Equal(["api:read"], grant.Context.Scope);
    }

    // ───────────────────────────────────────────────────────────────────────
    // PR #135 review findings -- TDD reproduction tests.
    // S1: cross-client subject_token reuse (confused-deputy)
    // S1-second: forwarded AD bypasses requesting client's allowlist
    // S2: requested_token_type / audience / resource silently dropped
    // S3: JWT typ-header cross-type confusion
    // C2 / C3 verified incidentally where applicable.
    // ───────────────────────────────────────────────────────────────────────

    [Fact]
    public async Task S1_SubjectToken_issued_to_different_client_rejected_by_default()
    {
        // Subject token was issued to client-A; client-B presents it for exchange.
        // Default policy MUST reject -- otherwise any leaked AS-signed token is exchangeable
        // by any client (confused deputy).
        var subject = new SubjectTokenContext("alice", null, ["openid"], null)
        {
            OriginalClientId = "client-A",
            JwtTokenType = JsonWebTokenTypes.AccessToken,
        };
        var (handler, _) = CreateHandlerWith(TokenExchangeTokenTypes.AccessToken, subject);
        var requestingClient = ClientWithAllowlist(TokenExchangeTokenTypes.AccessToken); // ClientId = "test-client"
        var request = ExchangeRequest(TokenExchangeTokenTypes.AccessToken);

        var result = await handler.AuthorizeAsync(request, requestingClient, TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
        Assert.Contains("issued to a different client", error.ErrorDescription, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task S1_SubjectToken_with_undeterminable_origin_rejected_by_default()
    {
        // A subject_token whose issuing client cannot be read is the case the confused-deputy check
        // cannot decide, so it must refuse rather than skip: a token shaped to hide its origin would
        // otherwise clear the guard that a token naming another client fails.
        var subject = new SubjectTokenContext("alice", null, ["openid"], null)
        {
            OriginalClientId = null,
            JwtTokenType = JsonWebTokenTypes.AccessToken,
        };
        var (handler, _) = CreateHandlerWith(TokenExchangeTokenTypes.AccessToken, subject);
        var requestingClient = ClientWithAllowlist(TokenExchangeTokenTypes.AccessToken);
        var request = ExchangeRequest(TokenExchangeTokenTypes.AccessToken);

        var result = await handler.AuthorizeAsync(request, requestingClient, TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
        Assert.Contains("could not be determined", error.ErrorDescription, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task S1_SubjectToken_with_undeterminable_origin_allowed_when_client_opted_in()
    {
        // The opt-out covers both shapes the guard refuses: a token issued to another client, and one
        // whose issuer cannot be read at all. A broker trusted with the first is trusted with the second.
        var subject = new SubjectTokenContext("alice", null, ["openid"], null)
        {
            OriginalClientId = null,
            JwtTokenType = JsonWebTokenTypes.AccessToken,
        };
        var (handler, _) = CreateHandlerWith(TokenExchangeTokenTypes.AccessToken, subject);
        var brokerClient = new ClientInfo(ClientId)
        {
            TokenExchangeAllowedSubjectTokenTypes = [TokenExchangeTokenTypes.AccessToken],
            AllowCrossClientSubjectTokenExchange = true,
        };
        var request = ExchangeRequest(TokenExchangeTokenTypes.AccessToken);

        var result = await handler.AuthorizeAsync(request, brokerClient, TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.Equal("alice", grant.AuthSession.Subject);
    }

    [Fact]
    public async Task S1_SubjectToken_cross_client_allowed_when_client_opted_in()
    {
        var subject = new SubjectTokenContext("alice", null, ["openid"], null)
        {
            OriginalClientId = "client-A",
            JwtTokenType = JsonWebTokenTypes.AccessToken,
        };
        var (handler, _) = CreateHandlerWith(TokenExchangeTokenTypes.AccessToken, subject);
        var brokerClient = new ClientInfo(ClientId)
        {
            TokenExchangeAllowedSubjectTokenTypes = [TokenExchangeTokenTypes.AccessToken],
            AllowCrossClientSubjectTokenExchange = true,  // explicit opt-in for broker scenarios
        };
        var request = ExchangeRequest(TokenExchangeTokenTypes.AccessToken);

        var result = await handler.AuthorizeAsync(request, brokerClient, TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.Equal("alice", grant.AuthSession.Subject);
    }

    [Fact]
    public async Task S1_SubjectToken_same_client_accepted_without_opt_in()
    {
        // Baseline: when subject_token's original client == requesting client (the normal
        // self-exchange case), default policy accepts without opt-in.
        var subject = new SubjectTokenContext("alice", null, ["openid"], null)
        {
            OriginalClientId = ClientId,
            JwtTokenType = JsonWebTokenTypes.AccessToken,
        };
        var (handler, _) = CreateHandlerWith(TokenExchangeTokenTypes.AccessToken, subject);
        var requestingClient = ClientWithAllowlist(TokenExchangeTokenTypes.AccessToken);
        var request = ExchangeRequest(TokenExchangeTokenTypes.AccessToken);

        var result = await handler.AuthorizeAsync(request, requestingClient, TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.Equal("alice", grant.AuthSession.Subject);
    }

    [Fact]
    public async Task S1_second_ForwardedAD_not_in_requesting_client_allowlist_rejected()
    {
        // Subject_token carries authorization_details with type "payment_initiation".
        // Requesting client's AuthorizationDetailsTypes allowlist excludes "payment_initiation".
        // The handler MUST reject -- without this check, Client A's expensive grants would
        // flow into Client B even if Client B was never authorised to use them.
        var ad = new JsonArray(new JsonObject { ["type"] = "payment_initiation" });
        var subject = new SubjectTokenContext("alice", null, ["openid"], ad)
        {
            OriginalClientId = ClientId,
            JwtTokenType = JsonWebTokenTypes.AccessToken,
        };
        var (handler, _) = CreateHandlerWith(TokenExchangeTokenTypes.AccessToken, subject);
        var clientWithDifferentAllowlist = new ClientInfo(ClientId)
        {
            TokenExchangeAllowedSubjectTokenTypes = [TokenExchangeTokenTypes.AccessToken],
            AuthorizationDetailsTypes = ["account_information"],  // does NOT include payment_initiation
        };
        var request = ExchangeRequest(TokenExchangeTokenTypes.AccessToken);

        var result = await handler.AuthorizeAsync(request, clientWithDifferentAllowlist, TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
        Assert.Contains("payment_initiation", error.ErrorDescription);
    }

    [Fact]
    public async Task S2_Audience_parameter_propagates_when_allowlisted()
    {
        var subject = new SubjectTokenContext("alice", null, ["openid"], null)
        {
            OriginalClientId = ClientId,
            JwtTokenType = JsonWebTokenTypes.AccessToken,
        };
        var (handler, _) = CreateHandlerWith(TokenExchangeTokenTypes.AccessToken, subject);
        var clientInfo = ClientWithAllowlist(TokenExchangeTokenTypes.AccessToken);
        // Default-deny: the requested audiences must be on the client's audience allowlist.
        clientInfo.TokenExchangeAllowedAudiences = ["https://api1.example.com", "https://api2.example.com"];
        var request = ExchangeRequest(TokenExchangeTokenTypes.AccessToken) with
        {
            Audiences = ["https://api1.example.com", "https://api2.example.com"],
        };

        var result = await handler.AuthorizeAsync(request, clientInfo, TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.Equal(request.Audiences, grant.Context.Audiences);
    }

    [Fact]
    public async Task Audience_rejected_when_client_has_no_allowlist()
    {
        // Default-deny: a client that requests an audience without an explicit
        // TokenExchangeAllowedAudiences allowlist is rejected with invalid_target. Otherwise the
        // client could mint a token for any target service it names in the issued token's aud.
        var subject = new SubjectTokenContext("alice", null, ["openid"], null)
        {
            OriginalClientId = ClientId,
            JwtTokenType = JsonWebTokenTypes.AccessToken,
        };
        var (handler, _) = CreateHandlerWith(TokenExchangeTokenTypes.AccessToken, subject);
        var clientInfo = ClientWithAllowlist(TokenExchangeTokenTypes.AccessToken); // no audience allowlist
        var request = ExchangeRequest(TokenExchangeTokenTypes.AccessToken) with
        {
            Audiences = ["https://victim.example.com"],
        };

        var result = await handler.AuthorizeAsync(request, clientInfo, TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidTarget, error.Error);
    }

    [Fact]
    public async Task Audience_rejected_when_not_in_allowlist()
    {
        var subject = new SubjectTokenContext("alice", null, ["openid"], null)
        {
            OriginalClientId = ClientId,
            JwtTokenType = JsonWebTokenTypes.AccessToken,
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

        var result = await handler.AuthorizeAsync(request, clientInfo, TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidTarget, error.Error);
        Assert.Contains("api2.example.com", error.ErrorDescription);
        Assert.Contains("api3.example.com", error.ErrorDescription);
        Assert.DoesNotContain("api1.example.com", error.ErrorDescription);
    }

    [Fact]
    public async Task Resource_rejected_when_not_in_declared_audience_allowlist()
    {
        // RFC 8707 resource values land in the issued token's aud claim exactly like RFC 8693
        // audience values do, so a client restricted to api1 must not escape to api2 simply by
        // renaming the parameter from audience to resource.
        var subject = new SubjectTokenContext("alice", null, ["openid"], null)
        {
            OriginalClientId = ClientId,
            JwtTokenType = JsonWebTokenTypes.AccessToken,
        };
        var (handler, _) = CreateHandlerWith(TokenExchangeTokenTypes.AccessToken, subject);
        var clientInfo = ClientWithAllowlist(TokenExchangeTokenTypes.AccessToken);
        clientInfo.TokenExchangeAllowedAudiences = ["https://api1.example.com"];
        var request = ExchangeRequest(TokenExchangeTokenTypes.AccessToken) with
        {
            Resources = [new Uri("https://api2.example.com")],
        };

        var result = await handler.AuthorizeAsync(request, clientInfo, TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidTarget, error.Error);
        Assert.Contains("api2.example.com", error.ErrorDescription);
    }

    [Fact]
    public async Task Resource_and_audience_propagate_when_both_in_declared_allowlist()
    {
        var subject = new SubjectTokenContext("alice", null, ["openid"], null)
        {
            OriginalClientId = ClientId,
            JwtTokenType = JsonWebTokenTypes.AccessToken,
        };
        var (handler, _) = CreateHandlerWith(TokenExchangeTokenTypes.AccessToken, subject);
        var clientInfo = ClientWithAllowlist(TokenExchangeTokenTypes.AccessToken);
        clientInfo.TokenExchangeAllowedAudiences = ["https://api1.example.com", "https://api2.example.com"];
        var request = ExchangeRequest(TokenExchangeTokenTypes.AccessToken) with
        {
            Audiences = ["https://api1.example.com"],
            Resources = [new Uri("https://api2.example.com")],
        };

        var result = await handler.AuthorizeAsync(request, clientInfo, TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.Equal(request.Audiences, grant.Context.Audiences);
        Assert.Equal(request.Resources, grant.Context.Resources);
    }

    [Fact]
    public async Task S2_Resource_parameter_propagates_to_AuthorizationContext()
    {
        var subject = new SubjectTokenContext("alice", null, ["openid"], null)
        {
            OriginalClientId = ClientId,
            JwtTokenType = JsonWebTokenTypes.AccessToken,
        };
        var (handler, _) = CreateHandlerWith(TokenExchangeTokenTypes.AccessToken, subject);
        var clientInfo = ClientWithAllowlist(TokenExchangeTokenTypes.AccessToken);
        var request = ExchangeRequest(TokenExchangeTokenTypes.AccessToken) with
        {
            Resources = [new Uri("https://api.example.com")],
        };

        var result = await handler.AuthorizeAsync(request, clientInfo, TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.NotNull(grant.Context.Resources);
        Assert.Single(grant.Context.Resources!);
        Assert.Equal(request.Resources[0], grant.Context.Resources![0]);
    }

    [Fact]
    public async Task S2_RequestedTokenType_other_than_access_token_rejected_explicitly()
    {
        // Slice 1 issues only access_token. A client asking for id_token / refresh_token / jwt
        // must be rejected loudly rather than silently downgraded -- otherwise the client
        // assumes it got what it asked for and breaks downstream.
        var subject = new SubjectTokenContext("alice", null, ["openid"], null)
        {
            OriginalClientId = ClientId,
            JwtTokenType = JsonWebTokenTypes.AccessToken,
        };
        var (handler, _) = CreateHandlerWith(TokenExchangeTokenTypes.AccessToken, subject);
        var clientInfo = ClientWithAllowlist(TokenExchangeTokenTypes.AccessToken);
        var request = ExchangeRequest(TokenExchangeTokenTypes.AccessToken) with
        {
            RequestedTokenType = TokenExchangeTokenTypes.IdToken,
        };

        var result = await handler.AuthorizeAsync(request, clientInfo, TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
        Assert.Contains("requested_token_type", error.ErrorDescription);
    }

    [Fact]
    public async Task S3_IdTokenTyp_rejected_when_subject_token_type_is_access_token()
    {
        // A JWT minted as a refresh token presented under subject_token_type=access_token is a cross-type
        // confusion: the two carry different authority and are redeemed at different places. Reject even
        // though the signature validates.
        var subject = new SubjectTokenContext("alice", null, ["openid"], null)
        {
            OriginalClientId = ClientId,
            JwtTokenType = JwtTypes.RefreshToken,  // typ mismatch
        };
        var (handler, _) = CreateHandlerWith(TokenExchangeTokenTypes.AccessToken, subject);
        var clientInfo = ClientWithAllowlist(TokenExchangeTokenTypes.AccessToken);
        var request = ExchangeRequest(TokenExchangeTokenTypes.AccessToken);

        var result = await handler.AuthorizeAsync(request, clientInfo, TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
    }

    [Fact]
    public async Task C3_ActorTokenType_not_in_allowlist_rejected_same_as_subject()
    {
        // The TokenExchangeAllowedSubjectTokenTypes allowlist applies symmetrically to actor
        // tokens -- if the client is not permitted to exchange access_token as a SUBJECT, they
        // are not permitted to use access_token as an ACTOR either.
        var subject = new SubjectTokenContext("alice", null, ["openid"], null)
        {
            OriginalClientId = ClientId,
            JwtTokenType = JsonWebTokenTypes.AccessToken,
        };
        const string actorWire = "actor.jwt";
        var actor = new SubjectTokenContext("svc-worker", null, null, null)
        {
            OriginalClientId = ClientId,
            JwtTokenType = JsonWebTokenTypes.AccessToken,
        };
        var (handler, resolverMock) = CreateHandlerWith(TokenExchangeTokenTypes.IdToken, subject);
        resolverMock
            .Setup(r => r.ResolveAsync(actorWire, It.IsAny<CancellationToken>()))
            .ReturnsAsync(actor);

        // Client allowlist only id_token (subject); actor_token_type=access_token NOT in allowlist.
        var clientInfo = new ClientInfo(ClientId)
        {
            TokenExchangeAllowedSubjectTokenTypes = [TokenExchangeTokenTypes.IdToken],
        };
        var request = ExchangeRequest(TokenExchangeTokenTypes.IdToken) with
        {
            ActorToken = actorWire,
            ActorTokenType = TokenExchangeTokenTypes.AccessToken,  // not in allowlist
        };

        var result = await handler.AuthorizeAsync(request, clientInfo, TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
        Assert.Contains("allow list", error.ErrorDescription, StringComparison.OrdinalIgnoreCase);
    }

    // ──── helpers ────

    private (TokenExchangeGrantHandler Handler, Mock<ISubjectTokenResolver> ResolverMock) CreateHandlerWith(
        string tokenType, SubjectTokenContext resolvedContext)
    {
        var (handler, resolverMock) = CreateHandlerWithResolverMock(tokenType);
        resolverMock
            .Setup(r => r.ResolveAsync(SubjectTokenWire, It.IsAny<CancellationToken>()))
            .ReturnsAsync(resolvedContext);
        return (handler, resolverMock);
    }

    private (TokenExchangeGrantHandler Handler, Mock<ISubjectTokenResolver> ResolverMock)
        CreateHandlerWithResolverMock(string tokenType)
    {
        // A resolver of a host's own, which implements only the member that is not told the client and the type
        var resolverMock = new Mock<ISubjectTokenResolver>(MockBehavior.Strict);
        resolverMock
            .Setup(r => r.ResolveAsync(
                It.IsAny<ClientInfo>(), It.IsAny<string>(), It.IsAny<string>(), It.IsAny<CancellationToken>()))
            .CallBase();

        var services = new ServiceCollection();
        services.AddKeyedSingleton(tokenType, resolverMock.Object);
        var sp = services.BuildServiceProvider();

        var handler = new TokenExchangeGrantHandler(sp, _sessionIdGenerator.Object, _timeProvider);
        return (handler, resolverMock);
    }

    private TokenExchangeGrantHandler CreateHandlerWithoutResolvers()
    {
        var sp = new ServiceCollection().BuildServiceProvider();
        return new TokenExchangeGrantHandler(sp, _sessionIdGenerator.Object, _timeProvider);
    }

    private static ClientInfo ClientWithAllowlist(params string[]? allowlist) =>
        new(ClientId) { TokenExchangeAllowedSubjectTokenTypes = allowlist };

    private static TokenRequest ExchangeRequest(string subjectTokenType) => new()
    {
        GrantType = GrantTypes.TokenExchange,
        SubjectToken = SubjectTokenWire,
        SubjectTokenType = subjectTokenType,
    };

    /// <summary>
    /// A type a host's own resolver reports: under the ID token URI it names no other kind of token, under the generic
    /// JWT URI the resolver decides, and a token that is not a JWT reports none.
    /// </summary>
    [Theory]
    [InlineData(TokenExchangeTokenTypes.IdToken, null, true)]
    [InlineData(TokenExchangeTokenTypes.IdToken, JsonWebTokenTypes.Jwt, true)]
    [InlineData(TokenExchangeTokenTypes.IdToken, "custom+jwt", true)]
    [InlineData(TokenExchangeTokenTypes.IdToken, JsonWebTokenTypes.AccessToken, false)]
    [InlineData(TokenExchangeTokenTypes.AccessToken, null, true)]
    [InlineData(TokenExchangeTokenTypes.AccessToken, JsonWebTokenTypes.Jwt, false)]
    [InlineData(TokenExchangeTokenTypes.Jwt, JsonWebTokenTypes.VerifiableCredential, true)]
    public async Task ReportedTokenType_IsMatchedAgainstTheTypeUri(string tokenTypeUri, string? tokenType, bool exchanged)
    {
        var subject = new SubjectTokenContext("alice", null, ["openid"], null)
        {
            OriginalClientId = ClientId,
            JwtTokenType = tokenType,
        };
        var (handler, _) = CreateHandlerWith(tokenTypeUri, subject);

        var result = await handler.AuthorizeAsync(
            ExchangeRequest(tokenTypeUri), ClientWithAllowlist(tokenTypeUri), TestContext.Current.CancellationToken);

        Assert.Equal(!exchanged, result.TryGetFailure(out var error));
        Assert.Equal(exchanged ? null : ErrorCodes.InvalidRequest, error?.Error);
    }

    /// <summary>
    /// A resolver told the client and the type the token was presented under decides both itself.
    /// </summary>
    [Fact]
    public async Task TheRequestingClientAndTheDeclaredType_ReachTheResolver()
    {
        var clientInfo = ClientWithAllowlist(TokenExchangeTokenTypes.Jwt);
        var (handler, resolverMock) = CreateHandlerWithResolverMock(TokenExchangeTokenTypes.Jwt);
        resolverMock
            .Setup(r => r.ResolveAsync(
                clientInfo, SubjectTokenWire, TokenExchangeTokenTypes.Jwt, It.IsAny<CancellationToken>()))
            .ReturnsAsync(new SubjectTokenContext("alice", null, ["openid"], null) { OriginalClientId = ClientId });

        var result = await handler.AuthorizeAsync(
            ExchangeRequest(TokenExchangeTokenTypes.Jwt), clientInfo, TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out _));
    }

    [Theory]
    [InlineData(ClientId, true)]
    [InlineData("another-client", false)]
    public async Task ABoundSubjectToken_CommitsItsOwnClientToTheBinding(string issuedTo, bool committed)
    {
        var subject = new SubjectTokenContext(TestSubject, Issuer: null, Scope: null, AuthorizationDetails: null)
        {
            OriginalClientId = issuedTo,
            ProofKeyThumbprint = "the-key",
            CertificateSha256Thumbprint = "the-certificate",
        };
        var (handler, _) = CreateHandlerWith(TokenExchangeTokenTypes.AccessToken, subject);
        var requester = ClientWithAllowlist(TokenExchangeTokenTypes.AccessToken) with
        {
            AllowCrossClientSubjectTokenExchange = true,
        };

        var result = await handler.AuthorizeAsync(
            ExchangeRequest(TokenExchangeTokenTypes.AccessToken), requester, TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.Equal(committed ? "the-key" : null, grant.Context.ProofKeyThumbprint);
        Assert.Equal(committed ? "the-certificate" : null, grant.Context.CertificateSha256Thumbprint);
    }
}
