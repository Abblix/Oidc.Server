// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Net.Http;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Token;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.RandomGenerators;
using Abblix.Oidc.Server.Features.Tokens;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Token;

public partial class TokenRequestProcessorTests
{
    private readonly Mock<IAccessTokenService> _accessTokenService;
    private readonly Mock<IRefreshTokenService> _refreshTokenService;
    private readonly Mock<IIdentityTokenService> _identityTokenService;
    private readonly Mock<ITokenAuthorizationContextEvaluator> _contextEvaluator;
    private readonly Mock<IGrantIdGenerator> _grantIdGenerator;
    private readonly TokenRequestProcessor _processor;

    private const string NewGrantId = "grant_new";
    private const string ExistingGrantId = "grant_existing";

    public TokenRequestProcessorTests()
    {
        _accessTokenService = new Mock<IAccessTokenService>(MockBehavior.Strict);
        _refreshTokenService = new Mock<IRefreshTokenService>(MockBehavior.Strict);
        _identityTokenService = new Mock<IIdentityTokenService>(MockBehavior.Strict);
        _contextEvaluator = new Mock<ITokenAuthorizationContextEvaluator>(MockBehavior.Strict);
        _grantIdGenerator = new Mock<IGrantIdGenerator>(MockBehavior.Strict);
        _grantIdGenerator.Setup(g => g.GenerateGrantId()).Returns(NewGrantId);
        _processor = new TokenRequestProcessor(
            _accessTokenService.Object,
            _refreshTokenService.Object,
            _identityTokenService.Object,
            _contextEvaluator.Object,
            _grantIdGenerator.Object);
    }

    private static TokenRequest CreateTokenRequest() => new()
    {
        GrantType = GrantTypes.AuthorizationCode,
        Code = "auth_code_123",
    };

    private static AuthSession CreateAuthSession() => new(
        "user_123",
        "session_123",
        TimeProvider.System.GetUtcNow(),
        "local");

    private static AuthorizedGrant CreateAuthorizedGrant(string[] scopes) => new(
        CreateAuthSession(),
        new AuthorizationContext(TestConstants.DefaultClientId, scopes, null));

    private static ClientInfo RefreshingClient() => new(TestConstants.DefaultClientId)
    {
        OfflineAccess = OfflineAccess.ConsentRequired,
        AllowedGrantTypes = CodeAndRefreshGrants,
    };

    private static ValidTokenRequest CreateValidTokenRequest(string[] scopes)
    {
        var tokenRequest = CreateTokenRequest();
        var authorizedGrant = CreateAuthorizedGrant(scopes);
        return new ValidTokenRequest(
            tokenRequest,
            authorizedGrant,
            RefreshingClient(),
            [],
            []);
    }

    private static readonly DateTimeOffset AccessTokenIssuedAt = new(2024, 1, 15, 12, 0, 0, TimeSpan.Zero);

    private const string AccessTokenScope = "api.read";

    private static EncodedJsonWebToken CreateAccessToken() => CreateAccessToken(TimeSpan.FromMinutes(10));

    private static EncodedJsonWebToken CreateAccessToken(TimeSpan lifetime, string[]? scope = null) => new(
        new Jwt.JsonWebToken
        {
            Payload =
            {
                IssuedAt = AccessTokenIssuedAt,
                ExpiresAt = AccessTokenIssuedAt + lifetime,
                Scope = scope ?? [AccessTokenScope],
            },
        },
        "access_token_jwt");

    private static EncodedJsonWebToken CreateRefreshToken() => new(
        new Jwt.JsonWebToken(),
        "refresh_token_jwt");

    private static EncodedJsonWebToken CreateIdToken() => new(
        new Jwt.JsonWebToken(),
        "id_token_jwt");

    [Fact]
    public async Task ProcessAsync_ShouldAlwaysCreateAccessToken()
    {
        var request = CreateValidTokenRequest([]);
        var accessToken = CreateAccessToken();
        var authContext = new AuthorizationContext(TestConstants.DefaultClientId, [], null);

        _contextEvaluator
            .Setup(e => e.EvaluateAuthorizationContext(It.IsAny<TenantDefinition>(), request))
            .Returns(authContext);

        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(
                TestTenant.Matched, It.IsAny<AuthSession>(),
                authContext,
                request.ClientInfo, null, It.IsAny<DateTimeOffset?>()))
            .ReturnsAsync(accessToken);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.True(result.TryGetSuccess(out var tokenIssued));
        Assert.Same(accessToken, tokenIssued.AccessToken);
        _accessTokenService.Verify(
            s => s.CreateAccessTokenAsync(
                TestTenant.Matched, It.IsAny<AuthSession>(),
                authContext,
                request.ClientInfo, null, It.IsAny<DateTimeOffset?>()),
            Times.Once);
    }

    // RFC 8707 section 2: invalid_target answers a resource "invalid, missing, unknown, or malformed", and a key
    // the profile forbids encrypting to is the resource's fault, not the server's.
    [Fact]
    public async Task ProcessAsync_AnAudienceKeyTheProfileRefuses_IsInvalidTarget()
    {
        var request = CreateValidTokenRequest([]);
        var authContext = new AuthorizationContext(TestConstants.DefaultClientId, [], null);
        _contextEvaluator.Setup(e => e.EvaluateAuthorizationContext(It.IsAny<TenantDefinition>(), request)).Returns(authContext);
        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(
                TestTenant.Matched, It.IsAny<AuthSession>(), authContext, request.ClientInfo, null,
                It.IsAny<DateTimeOffset?>()))
            .ThrowsAsync(new AudienceKeyRefusedException([new Uri("https://orders.example.com")], "RSA-OAEP-256", "refused"));

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidTarget, error.Error);
    }

    // Push mode mints the ID token in a request where the client's key set was not judged, so its refusal is
    // answered as the processor's error rather than as a server error.
    [Fact]
    public async Task ProcessAsync_AnIdTokenTheClientsKeySetCannotReceive_IsRefused()
    {
        var request = CreateValidTokenRequest([Scopes.OpenId]);
        var authContext = new AuthorizationContext(TestConstants.DefaultClientId, [Scopes.OpenId], null);
        _contextEvaluator.Setup(e => e.EvaluateAuthorizationContext(It.IsAny<TenantDefinition>(), request)).Returns(authContext);
        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(
                TestTenant.Matched, It.IsAny<AuthSession>(), authContext, request.ClientInfo, null,
                It.IsAny<DateTimeOffset?>()))
            .ReturnsAsync(CreateAccessToken());
        _identityTokenService
            .Setup(s => s.CreateIdentityTokenAsync(TestTenant.Matched, IdentityTokenRequestArg.For(request.ClientInfo, false, null, "access_token_jwt", null, null, authContext)))
            .ReturnsAsync(new OidcError(ErrorCodes.UnauthorizedClient, "no key to encrypt to"));

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.UnauthorizedClient, error.Error);
    }

    // OpenID Connect Core 1.0 section 3.1.3.3: the openid scope is answered with an ID Token.
    [Fact]
    public async Task ProcessAsync_WithOpenIdScope_ShouldCreateIdToken()
    {
        var scopes = new[] { Scopes.OpenId };
        var request = CreateValidTokenRequest(scopes);
        var accessToken = CreateAccessToken();
        var idToken = CreateIdToken();
        var authContext = new AuthorizationContext(TestConstants.DefaultClientId, scopes, null);

        _contextEvaluator
            .Setup(e => e.EvaluateAuthorizationContext(It.IsAny<TenantDefinition>(), request))
            .Returns(authContext);

        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(
                TestTenant.Matched, It.IsAny<AuthSession>(),
                authContext,
                request.ClientInfo, null, It.IsAny<DateTimeOffset?>()))
            .ReturnsAsync(accessToken);

        _identityTokenService
            .Setup(s => s.CreateIdentityTokenAsync(TestTenant.Matched, IdentityTokenRequestArg.For(request.ClientInfo, false, null, accessToken.EncodedJwt, null, null, authContext)))
            .ReturnsAsync(idToken);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.True(result.TryGetSuccess(out var tokenIssued));
        Assert.Same(idToken, tokenIssued.IdToken);
        _identityTokenService.Verify(
            s => s.CreateIdentityTokenAsync(TestTenant.Matched, IdentityTokenRequestArg.For(request.ClientInfo, false, null, accessToken.EncodedJwt, null, null, authContext)),
            Times.Once);
    }

    // OpenID Connect Core 1.0 section 11: offline_access requests a refresh token.
    [Fact]
    public async Task ProcessAsync_WithOfflineAccessScope_ShouldCreateRefreshToken()
    {
        var scopes = new[] { Scopes.OfflineAccess };
        var request = CreateValidTokenRequest(scopes);
        var accessToken = CreateAccessToken();
        var refreshToken = CreateRefreshToken();
        var authContext = new AuthorizationContext(TestConstants.DefaultClientId, scopes, null);

        _contextEvaluator
            .Setup(e => e.EvaluateAuthorizationContext(It.IsAny<TenantDefinition>(), request))
            .Returns(authContext);

        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(
                TestTenant.Matched, It.IsAny<AuthSession>(),
                authContext,
                request.ClientInfo, NewGrantId, It.IsAny<DateTimeOffset?>()))
            .ReturnsAsync(accessToken);

        _refreshTokenService
            .Setup(s => s.CreateRefreshTokenAsync(
                TestTenant.Matched, It.IsAny<AuthSession>(),
                It.IsAny<AuthorizationContext>(),
                request.ClientInfo,
                null, NewGrantId))
            .ReturnsAsync(refreshToken);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.True(result.TryGetSuccess(out var tokenIssued));
        Assert.Same(refreshToken, tokenIssued.RefreshToken);
        _refreshTokenService.Verify(
            s => s.CreateRefreshTokenAsync(
                TestTenant.Matched, It.IsAny<AuthSession>(),
                It.IsAny<AuthorizationContext>(),
                request.ClientInfo,
                null, NewGrantId),
            Times.Once);

        // One family, started once and shared: the access token setup above names the same identifier, and the
        // strict mock refuses any other.
        _grantIdGenerator.Verify(g => g.GenerateGrantId(), Times.Once);
    }

    // CIBA Core 1.0 section 10.3.1 requires the refresh token's hash in a push ID Token, so bindings are built
    // after the mint. Asserted on what the service receives, since the claim is written inside it.
    [Fact]
    public async Task ProcessAsync_ForAPushDelivery_BindsTheRefreshTokenThatWasJustMinted()
    {
        var scopes = new[] { Scopes.OpenId, Scopes.OfflineAccess };
        var request = CreateValidTokenRequest(scopes) with { PushDeliveryOf = "the-auth-req-id" };
        var accessToken = CreateAccessToken();
        var refreshToken = CreateRefreshToken();
        var idToken = CreateIdToken();
        var authContext = new AuthorizationContext(TestConstants.DefaultClientId, scopes, null);

        _contextEvaluator
            .Setup(e => e.EvaluateAuthorizationContext(It.IsAny<TenantDefinition>(), request))
            .Returns(authContext);

        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(
                TestTenant.Matched, It.IsAny<AuthSession>(),
                authContext,
                request.ClientInfo, NewGrantId, It.IsAny<DateTimeOffset?>()))
            .ReturnsAsync(accessToken);

        _refreshTokenService
            .Setup(s => s.CreateRefreshTokenAsync(
                TestTenant.Matched, It.IsAny<AuthSession>(),
                It.IsAny<AuthorizationContext>(),
                request.ClientInfo,
                null, NewGrantId))
            .ReturnsAsync(refreshToken);

        PushDeliveryBindings? captured = null;
        _identityTokenService
            .Setup(s => s.CreateIdentityTokenAsync(TestTenant.Matched, IdentityTokenRequestArg.For(request.ClientInfo, false, null, accessToken.EncodedJwt, null, null, authContext)))
            .Callback((TenantDefinition _, IdentityTokenRequest issued) => captured = issued.PushBindings)
            .ReturnsAsync(idToken);

        await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.NotNull(captured);
        Assert.Equal("the-auth-req-id", captured.AuthenticationRequestId);
        Assert.Equal(refreshToken.EncodedJwt, captured.RefreshToken);
    }

    // The control for ProcessAsync_ForAPushDelivery_BindsTheRefreshTokenThatWasJustMinted.
    [Fact]
    public async Task ProcessAsync_WithoutAPushDelivery_PassesNoBindings()
    {
        var scopes = new[] { Scopes.OpenId, Scopes.OfflineAccess };
        var request = CreateValidTokenRequest(scopes);
        var accessToken = CreateAccessToken();
        var refreshToken = CreateRefreshToken();
        var idToken = CreateIdToken();
        var authContext = new AuthorizationContext(TestConstants.DefaultClientId, scopes, null);

        _contextEvaluator
            .Setup(e => e.EvaluateAuthorizationContext(It.IsAny<TenantDefinition>(), request))
            .Returns(authContext);

        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(
                TestTenant.Matched, It.IsAny<AuthSession>(),
                authContext,
                request.ClientInfo, NewGrantId, It.IsAny<DateTimeOffset?>()))
            .ReturnsAsync(accessToken);

        _refreshTokenService
            .Setup(s => s.CreateRefreshTokenAsync(
                TestTenant.Matched, It.IsAny<AuthSession>(),
                It.IsAny<AuthorizationContext>(),
                request.ClientInfo,
                null, NewGrantId))
            .ReturnsAsync(refreshToken);

        var captured = new PushDeliveryBindings("not-set", null);
        _identityTokenService
            .Setup(s => s.CreateIdentityTokenAsync(TestTenant.Matched, IdentityTokenRequestArg.For(request.ClientInfo, false, null, accessToken.EncodedJwt, null, null, authContext)))
            .Callback((TenantDefinition _, IdentityTokenRequest issued) => captured = issued.PushBindings!)
            .ReturnsAsync(idToken);

        await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        // Seeded non-null, so nothing being passed cannot be confused with the callback never running.
        Assert.Null(captured);
    }

    [Fact]
    public async Task ProcessAsync_WithBothScopes_ShouldCreateAllTokens()
    {
        var scopes = new[] { Scopes.OpenId, Scopes.OfflineAccess };
        var request = CreateValidTokenRequest(scopes);
        var accessToken = CreateAccessToken();
        var refreshToken = CreateRefreshToken();
        var idToken = CreateIdToken();
        var authContext = new AuthorizationContext(TestConstants.DefaultClientId, scopes, null);

        _contextEvaluator
            .Setup(e => e.EvaluateAuthorizationContext(It.IsAny<TenantDefinition>(), request))
            .Returns(authContext);

        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(
                TestTenant.Matched, It.IsAny<AuthSession>(),
                authContext,
                request.ClientInfo, NewGrantId, It.IsAny<DateTimeOffset?>()))
            .ReturnsAsync(accessToken);

        _refreshTokenService
            .Setup(s => s.CreateRefreshTokenAsync(
                TestTenant.Matched, It.IsAny<AuthSession>(),
                It.IsAny<AuthorizationContext>(),
                request.ClientInfo,
                null, NewGrantId))
            .ReturnsAsync(refreshToken);

        _identityTokenService
            .Setup(s => s.CreateIdentityTokenAsync(TestTenant.Matched, IdentityTokenRequestArg.For(request.ClientInfo, false, null, accessToken.EncodedJwt, null, null, authContext)))
            .ReturnsAsync(idToken);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.True(result.TryGetSuccess(out var tokenIssued));
        Assert.Same(accessToken, tokenIssued.AccessToken);
        Assert.Same(refreshToken, tokenIssued.RefreshToken);
        Assert.Same(idToken, tokenIssued.IdToken);
    }

    [Fact]
    public async Task ProcessAsync_WithoutOpenIdScope_ShouldNotCreateIdToken()
    {
        var scopes = new[] { "api.read" };
        var request = CreateValidTokenRequest(scopes);
        var accessToken = CreateAccessToken();
        var authContext = new AuthorizationContext(TestConstants.DefaultClientId, scopes, null);

        _contextEvaluator
            .Setup(e => e.EvaluateAuthorizationContext(It.IsAny<TenantDefinition>(), request))
            .Returns(authContext);

        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(
                TestTenant.Matched, It.IsAny<AuthSession>(),
                authContext,
                request.ClientInfo, null, It.IsAny<DateTimeOffset?>()))
            .ReturnsAsync(accessToken);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.True(result.TryGetSuccess(out var tokenIssued));
        Assert.Null(tokenIssued.IdToken);
        _identityTokenService.VerifyNoOtherCalls();
    }

    // A password or jwt-bearer grant takes offline_access straight from the token request.
    [Theory]
    [InlineData(OfflineAccess.Disabled, true)]
    [InlineData(OfflineAccess.ConsentRequired, false)]
    public async Task ProcessAsync_OfflineAccessFromClientNotAllowedIt_IsIgnored(
        OfflineAccess offlineAccess, bool mayReceiveRefreshToken)
    {
        const string ApiScope = "api.read";
        var request = new ValidTokenRequest(
            CreateTokenRequest(),
            CreateAuthorizedGrant([ApiScope, Scopes.OfflineAccess]),
            new ClientInfo(TestConstants.DefaultClientId)
            {
                OfflineAccess = offlineAccess,
                AllowedGrantTypes = mayReceiveRefreshToken ? CodeAndRefreshGrants : [GrantTypes.AuthorizationCode],
            },
            [],
            []);
        var evaluated = new AuthorizationContext(TestConstants.DefaultClientId, [ApiScope, Scopes.OfflineAccess], null);
        _contextEvaluator
            .Setup(e => e.EvaluateAuthorizationContext(It.IsAny<TenantDefinition>(), request))
            .Returns(evaluated);

        AuthorizationContext? issuedUnder = null;
        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(
                TestTenant.Matched, It.IsAny<AuthSession>(),
                It.IsAny<AuthorizationContext>(),
                request.ClientInfo, null, It.IsAny<DateTimeOffset?>()))
            .Callback((TenantDefinition _, AuthSession _, AuthorizationContext context, ClientInfo _, string? _, DateTimeOffset? _) =>
                issuedUnder = context)
            .ReturnsAsync(CreateAccessToken());

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.True(result.TryGetSuccess(out var tokenIssued));
        Assert.Null(tokenIssued.RefreshToken);
        Assert.NotNull(issuedUnder);
        Assert.Equal([ApiScope], issuedUnder.Scope);
        _refreshTokenService.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task ProcessAsync_WithoutOfflineAccessScope_ShouldNotCreateRefreshToken()
    {
        var scopes = new[] { "api.read" };
        var request = CreateValidTokenRequest(scopes);
        var accessToken = CreateAccessToken();
        var authContext = new AuthorizationContext(TestConstants.DefaultClientId, scopes, null);

        _contextEvaluator
            .Setup(e => e.EvaluateAuthorizationContext(It.IsAny<TenantDefinition>(), request))
            .Returns(authContext);

        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(
                TestTenant.Matched, It.IsAny<AuthSession>(),
                authContext,
                request.ClientInfo, null, It.IsAny<DateTimeOffset?>()))
            .ReturnsAsync(accessToken);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.True(result.TryGetSuccess(out var tokenIssued));
        Assert.Null(tokenIssued.RefreshToken);
        _refreshTokenService.VerifyNoOtherCalls();
        _grantIdGenerator.Verify(g => g.GenerateGrantId(), Times.Never);
    }

    [Fact]
    public async Task ProcessAsync_TokenExchange_KeepsTheAccessTokenInTheSubjectTokensFamily()
    {
        var authSession = CreateAuthSession();
        var authContext = new AuthorizationContext(TestConstants.DefaultClientId, [Scopes.OpenId], null);
        var subjectExpiresAt = new DateTimeOffset(2024, 1, 15, 13, 0, 0, TimeSpan.Zero);
        var request = new ValidTokenRequest(
            new TokenRequest { GrantType = GrantTypes.TokenExchange },
            new AuthorizedGrant(authSession, authContext) { GrantId = ExistingGrantId, ExpiresNoLaterThan = subjectExpiresAt },
            RefreshingClient(),
            [],
            []);
        var accessToken = CreateAccessToken();

        _contextEvaluator
            .Setup(e => e.EvaluateAuthorizationContext(It.IsAny<TenantDefinition>(), request))
            .Returns(authContext);
        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(
                TestTenant.Matched,
                authSession, authContext, request.ClientInfo, ExistingGrantId, subjectExpiresAt))
            .ReturnsAsync(accessToken);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.True(result.TryGetSuccess(out var tokenIssued));
        Assert.Same(accessToken, tokenIssued.AccessToken);
        Assert.Null(tokenIssued.RefreshToken);
        _grantIdGenerator.Verify(g => g.GenerateGrantId(), Times.Never);
    }

    [Fact]
    public async Task ProcessAsync_RotatingATokenWithoutAFamily_StartsOne()
    {
        var legacyRefreshToken = new Jwt.JsonWebToken();
        var authSession = CreateAuthSession();
        var authContext = new AuthorizationContext(TestConstants.DefaultClientId, [Scopes.OfflineAccess], null);
        var request = new ValidTokenRequest(
            new TokenRequest { GrantType = GrantTypes.RefreshToken },
            new RefreshTokenAuthorizedGrant(authSession, authContext, legacyRefreshToken),
            RefreshingClient(),
            [],
            []);
        var newRefreshToken = CreateRefreshToken();

        _contextEvaluator
            .Setup(e => e.EvaluateAuthorizationContext(It.IsAny<TenantDefinition>(), request))
            .Returns(authContext);
        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(TestTenant.Matched, authSession, authContext, request.ClientInfo, NewGrantId, null))
            .ReturnsAsync(CreateAccessToken());
        _refreshTokenService
            .Setup(s => s.TrySpendAsync(TestTenant.Matched, legacyRefreshToken, request.ClientInfo))
            .ReturnsAsync(true);

        _refreshTokenService
            .Setup(s => s.CreateRefreshTokenAsync(
                TestTenant.Matched,
                authSession, authContext, request.ClientInfo, legacyRefreshToken, NewGrantId))
            .ReturnsAsync(newRefreshToken);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.True(result.TryGetSuccess(out var tokenIssued));
        Assert.Same(newRefreshToken, tokenIssued.RefreshToken);
        _grantIdGenerator.Verify(g => g.GenerateGrantId(), Times.Once);
    }

    // The access token still came from the presented one, so it stays in that token's family and dies with it.
    [Fact]
    public async Task ProcessAsync_RefreshWithoutOfflineAccess_KeepsTheAccessTokenInThePresentedFamily()
    {
        var existingRefreshToken = new Jwt.JsonWebToken { Payload = { GrantId = ExistingGrantId } };
        var authSession = CreateAuthSession();
        var narrowedContext = new AuthorizationContext(TestConstants.DefaultClientId, [Scopes.OpenId], null);
        var request = new ValidTokenRequest(
            new TokenRequest { GrantType = GrantTypes.RefreshToken },
            new RefreshTokenAuthorizedGrant(
                authSession,
                new AuthorizationContext(TestConstants.DefaultClientId, [Scopes.OpenId, Scopes.OfflineAccess], null),
                existingRefreshToken),
            RefreshingClient(),
            [],
            []);
        var accessToken = CreateAccessToken();

        _contextEvaluator
            .Setup(e => e.EvaluateAuthorizationContext(It.IsAny<TenantDefinition>(), request))
            .Returns(narrowedContext);
        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(TestTenant.Matched, authSession, narrowedContext, request.ClientInfo, ExistingGrantId, null))
            .ReturnsAsync(accessToken);
        _identityTokenService
            .Setup(s => s.CreateIdentityTokenAsync(TestTenant.Matched, IdentityTokenRequestArg.For(request.ClientInfo, false, null, accessToken.EncodedJwt, null, authSession, narrowedContext)))
            .ReturnsAsync(CreateIdToken());
        _refreshTokenService
            .Setup(s => s.Rotates(TestTenant.Matched, existingRefreshToken, request.ClientInfo))
            .Returns(false);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.True(result.TryGetSuccess(out var tokenIssued));
        Assert.Same(accessToken, tokenIssued.AccessToken);
        Assert.Null(tokenIssued.RefreshToken);
        _refreshTokenService.Verify(s => s.Rotates(TestTenant.Matched, existingRefreshToken, request.ClientInfo), Times.Once);
        _refreshTokenService.VerifyNoOtherCalls();
        _grantIdGenerator.Verify(g => g.GenerateGrantId(), Times.Never);
    }

    [Fact]
    public async Task ProcessAsync_ShouldReturnBearerTokenType()
    {
        var request = CreateValidTokenRequest([]);
        var accessToken = CreateAccessToken();
        var authContext = new AuthorizationContext(TestConstants.DefaultClientId, [], null);

        _contextEvaluator
            .Setup(e => e.EvaluateAuthorizationContext(It.IsAny<TenantDefinition>(), request))
            .Returns(authContext);

        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(
                TestTenant.Matched, It.IsAny<AuthSession>(),
                authContext,
                request.ClientInfo, null, It.IsAny<DateTimeOffset?>()))
            .ReturnsAsync(accessToken);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.True(result.TryGetSuccess(out var tokenIssued));
        Assert.Equal(TokenTypes.Bearer, tokenIssued.TokenType);
    }

    // RFC 6749 section 5.1: expires_in is the issued token's lifetime, which the source token's expiry may cut.
    [Theory]
    [InlineData(600)]
    [InlineData(30)]
    public async Task ProcessAsync_ShouldSetExpiresInFromTheIssuedToken(int lifetimeSeconds)
    {
        var request = CreateValidTokenRequest([]);
        var accessToken = CreateAccessToken(TimeSpan.FromSeconds(lifetimeSeconds));
        var authContext = new AuthorizationContext(TestConstants.DefaultClientId, [], null);

        _contextEvaluator
            .Setup(e => e.EvaluateAuthorizationContext(It.IsAny<TenantDefinition>(), request))
            .Returns(authContext);

        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(
                TestTenant.Matched, It.IsAny<AuthSession>(),
                authContext,
                request.ClientInfo, null, It.IsAny<DateTimeOffset?>()))
            .ReturnsAsync(accessToken);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.True(result.TryGetSuccess(out var tokenIssued));
        Assert.Equal(TimeSpan.FromSeconds(lifetimeSeconds), tokenIssued.ExpiresIn);
    }

    // RFC 8693 section 2.2.2 (invalid subject token) and RFC 6749 section 5.2 (expired grant): a token minted
    // already expired is refused rather than handed out.
    [Theory]
    [InlineData(0, GrantTypes.AuthorizationCode, ErrorCodes.InvalidGrant)]
    [InlineData(-1, GrantTypes.AuthorizationCode, ErrorCodes.InvalidGrant)]
    [InlineData(0, GrantTypes.TokenExchange, ErrorCodes.InvalidRequest)]
    [InlineData(-1, GrantTypes.TokenExchange, ErrorCodes.InvalidRequest)]
    public async Task ProcessAsync_TokenMintedAlreadyExpired_RefusesTheGrant(
        int lifetimeSeconds, string grantType, string expectedError)
    {
        var request = CreateValidTokenRequest([]);
        request = request with { Model = request.Model with { GrantType = grantType } };
        var authContext = new AuthorizationContext(TestConstants.DefaultClientId, [], null);
        _contextEvaluator
            .Setup(e => e.EvaluateAuthorizationContext(It.IsAny<TenantDefinition>(), request))
            .Returns(authContext);
        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(
                TestTenant.Matched, It.IsAny<AuthSession>(),
                authContext,
                request.ClientInfo, null, It.IsAny<DateTimeOffset?>()))
            .ReturnsAsync(CreateAccessToken(TimeSpan.FromSeconds(lifetimeSeconds)));

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(expectedError, error.Error);
    }

    [Theory]
    [InlineData(false, true)]
    [InlineData(true, false)]
    public async Task ProcessAsync_TokenWithoutIssueTimeOrExpiry_Throws(bool withIssuedAt, bool withExpiresAt)
    {
        var request = CreateValidTokenRequest([]);
        var authContext = new AuthorizationContext(TestConstants.DefaultClientId, [], null);
        var accessToken = CreateAccessToken();
        if (!withIssuedAt)
            accessToken.Token.Payload.IssuedAt = null;
        if (!withExpiresAt)
            accessToken.Token.Payload.ExpiresAt = null;

        _contextEvaluator
            .Setup(e => e.EvaluateAuthorizationContext(It.IsAny<TenantDefinition>(), request))
            .Returns(authContext);
        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(
                TestTenant.Matched, It.IsAny<AuthSession>(),
                authContext,
                request.ClientInfo, null, It.IsAny<DateTimeOffset?>()))
            .ReturnsAsync(accessToken);

        await Assert.ThrowsAsync<InvalidOperationException>(() => _processor.ProcessAsync(SingleIssuer.Tenant, request));
    }

    [Fact]
    public async Task ProcessAsync_ShouldEvaluateAuthorizationContext()
    {
        var request = CreateValidTokenRequest([]);
        var accessToken = CreateAccessToken();
        var authContext = new AuthorizationContext(TestConstants.DefaultClientId, [], null);

        _contextEvaluator
            .Setup(e => e.EvaluateAuthorizationContext(It.IsAny<TenantDefinition>(), request))
            .Returns(authContext);

        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(
                TestTenant.Matched, It.IsAny<AuthSession>(),
                authContext,
                request.ClientInfo, null, It.IsAny<DateTimeOffset?>()))
            .ReturnsAsync(accessToken);

        await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        _contextEvaluator.Verify(
            e => e.EvaluateAuthorizationContext(It.IsAny<TenantDefinition>(), request),
            Times.Once);
    }

    [Fact]
    public async Task ProcessAsync_ShouldPassAuthSessionToServices()
    {
        var request = CreateValidTokenRequest([]);
        var accessToken = CreateAccessToken();
        var authContext = new AuthorizationContext(TestConstants.DefaultClientId, [], null);

        _contextEvaluator
            .Setup(e => e.EvaluateAuthorizationContext(It.IsAny<TenantDefinition>(), request))
            .Returns(authContext);

        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(
                TestTenant.Matched,
                request.AuthorizedGrant.AuthSession,
                authContext,
                request.ClientInfo, null, null))
            .ReturnsAsync(accessToken);

        await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        _accessTokenService.Verify(
            s => s.CreateAccessTokenAsync(
                TestTenant.Matched,
                request.AuthorizedGrant.AuthSession,
                authContext,
                request.ClientInfo, null, null),
            Times.Once);
    }

    [Fact]
    public async Task ProcessAsync_WithRefreshTokenGrant_ShouldPassRefreshTokenToService()
    {
        var scopes = new[] { Scopes.OfflineAccess };
        var existingRefreshToken = new Jwt.JsonWebToken { Payload = { GrantId = ExistingGrantId } };
        var authSession = CreateAuthSession();
        var authContext = new AuthorizationContext(TestConstants.DefaultClientId, scopes, null);
        var refreshTokenGrant = new RefreshTokenAuthorizedGrant(
            authSession,
            authContext,
            existingRefreshToken);

        var tokenRequest = CreateTokenRequest();
        var request = new ValidTokenRequest(
            tokenRequest,
            refreshTokenGrant,
            RefreshingClient(),
            [],
            []);

        var accessToken = CreateAccessToken();
        var newRefreshToken = CreateRefreshToken();

        _contextEvaluator
            .Setup(e => e.EvaluateAuthorizationContext(It.IsAny<TenantDefinition>(), request))
            .Returns(authContext);

        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(
                TestTenant.Matched,
                authSession,
                authContext,
                request.ClientInfo, ExistingGrantId, null))
            .ReturnsAsync(accessToken);

        _refreshTokenService
            .Setup(s => s.TrySpendAsync(TestTenant.Matched, existingRefreshToken, request.ClientInfo))
            .ReturnsAsync(true);

        _refreshTokenService
            .Setup(s => s.CreateRefreshTokenAsync(
                TestTenant.Matched,
                authSession,
                authContext,
                request.ClientInfo,
                existingRefreshToken, ExistingGrantId))
            .ReturnsAsync(newRefreshToken);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.True(result.TryGetSuccess(out var tokenIssued));
        Assert.Same(newRefreshToken, tokenIssued.RefreshToken);
        _refreshTokenService.Verify(
            s => s.CreateRefreshTokenAsync(
                TestTenant.Matched,
                authSession,
                authContext,
                request.ClientInfo,
                existingRefreshToken, ExistingGrantId),
            Times.Once);
    }

    [Fact]
    public async Task ProcessAsync_WhenThePresentedTokenWasAlreadySpent_HandsNothingOver()
    {
        var scopes = new[] { Scopes.OfflineAccess };
        var existingRefreshToken = new Jwt.JsonWebToken { Payload = { GrantId = ExistingGrantId } };
        var authSession = CreateAuthSession();
        var authContext = new AuthorizationContext(TestConstants.DefaultClientId, scopes, null);
        var request = new ValidTokenRequest(
            CreateTokenRequest(),
            new RefreshTokenAuthorizedGrant(authSession, authContext, existingRefreshToken),
            RefreshingClient(),
            [],
            []);

        _contextEvaluator
            .Setup(e => e.EvaluateAuthorizationContext(It.IsAny<TenantDefinition>(), request))
            .Returns(authContext);
        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(TestTenant.Matched, authSession, authContext, request.ClientInfo, ExistingGrantId, null))
            .ReturnsAsync(CreateAccessToken());
        _refreshTokenService
            .Setup(s => s.CreateRefreshTokenAsync(
                TestTenant.Matched,
                authSession, authContext, request.ClientInfo, existingRefreshToken, ExistingGrantId))
            .ReturnsAsync(CreateRefreshToken());
        _refreshTokenService
            .Setup(s => s.TrySpendAsync(TestTenant.Matched, existingRefreshToken, request.ClientInfo))
            .ReturnsAsync(false);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidGrant, error.Error);
    }

    // The presented token is spent only after every token is issued, so a failure leaves it for a retry.
    [Fact]
    public async Task ProcessAsync_WhenTheIdentityTokenCannotBeIssued_SpendsNothing()
    {
        var scopes = new[] { Scopes.OpenId, Scopes.OfflineAccess };
        var existingRefreshToken = new Jwt.JsonWebToken { Payload = { GrantId = ExistingGrantId } };
        var authSession = CreateAuthSession();
        var authContext = new AuthorizationContext(TestConstants.DefaultClientId, scopes, null);
        var request = new ValidTokenRequest(
            CreateTokenRequest(),
            new RefreshTokenAuthorizedGrant(authSession, authContext, existingRefreshToken),
            RefreshingClient(),
            [],
            []);
        var accessToken = CreateAccessToken();

        _contextEvaluator
            .Setup(e => e.EvaluateAuthorizationContext(It.IsAny<TenantDefinition>(), request))
            .Returns(authContext);
        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(TestTenant.Matched, authSession, authContext, request.ClientInfo, ExistingGrantId, null))
            .ReturnsAsync(accessToken);
        _refreshTokenService
            .Setup(s => s.CreateRefreshTokenAsync(
                TestTenant.Matched,
                authSession, authContext, request.ClientInfo, existingRefreshToken, ExistingGrantId))
            .ReturnsAsync(CreateRefreshToken());
        _identityTokenService
            .Setup(s => s.CreateIdentityTokenAsync(TestTenant.Matched, IdentityTokenRequestArg.For(request.ClientInfo, false, null, accessToken.EncodedJwt, null, null, authContext)))
            .ThrowsAsync(new HttpRequestException("The client key set could not be fetched."));

        await Assert.ThrowsAsync<HttpRequestException>(() => _processor.ProcessAsync(SingleIssuer.Tenant, request));

        _refreshTokenService.Verify(
            s => s.TrySpendAsync(TestTenant.Matched, It.IsAny<Jwt.JsonWebToken>(), It.IsAny<ClientInfo>()), Times.Never);
    }

    // The presented token stays unspent, so a response handing out nothing leaves the client a usable one.
    [Fact]
    public async Task ProcessAsync_WhenTheIdentityTokenIsRefused_SpendsNothing()
    {
        var scopes = new[] { Scopes.OpenId, Scopes.OfflineAccess };
        var existingRefreshToken = new Jwt.JsonWebToken { Payload = { GrantId = ExistingGrantId } };
        var authSession = CreateAuthSession();
        var authContext = new AuthorizationContext(TestConstants.DefaultClientId, scopes, null);
        var request = new ValidTokenRequest(
            CreateTokenRequest(),
            new RefreshTokenAuthorizedGrant(authSession, authContext, existingRefreshToken),
            RefreshingClient(),
            [],
            []);
        var accessToken = CreateAccessToken();
        var refreshToken = CreateRefreshToken();

        _contextEvaluator
            .Setup(e => e.EvaluateAuthorizationContext(It.IsAny<TenantDefinition>(), request))
            .Returns(authContext);
        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(TestTenant.Matched, authSession, authContext, request.ClientInfo, ExistingGrantId, null))
            .ReturnsAsync(accessToken);
        _refreshTokenService
            .Setup(s => s.CreateRefreshTokenAsync(
                TestTenant.Matched,
                authSession, authContext, request.ClientInfo, existingRefreshToken, ExistingGrantId))
            .ReturnsAsync(refreshToken);
        _identityTokenService
            .Setup(s => s.CreateIdentityTokenAsync(TestTenant.Matched, IdentityTokenRequestArg.For(request.ClientInfo, false, null, accessToken.EncodedJwt, null, null, authContext)))
            .ReturnsAsync(new OidcError(ErrorCodes.UnauthorizedClient, "no key to encrypt to"));
        _refreshTokenService
            .Setup(s => s.TrySpendAsync(TestTenant.Matched, existingRefreshToken, request.ClientInfo))
            .ReturnsAsync(true);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.UnauthorizedClient, error.Error);
        _refreshTokenService.Verify(
            s => s.CreateRefreshTokenAsync(
                TestTenant.Matched,
                authSession, authContext, request.ClientInfo, existingRefreshToken, ExistingGrantId),
            Times.Once);
        _refreshTokenService.Verify(
            s => s.TrySpendAsync(TestTenant.Matched, It.IsAny<Jwt.JsonWebToken>(), It.IsAny<ClientInfo>()), Times.Never);
    }

    [Fact]
    public async Task ProcessAsync_WhenNoRefreshTokenIsIssued_SpendsNothing()
    {
        var scopes = new[] { Scopes.OfflineAccess };
        var existingRefreshToken = new Jwt.JsonWebToken { Payload = { GrantId = ExistingGrantId } };
        var authSession = CreateAuthSession();
        var authContext = new AuthorizationContext(TestConstants.DefaultClientId, scopes, null);
        var request = new ValidTokenRequest(
            CreateTokenRequest(),
            new RefreshTokenAuthorizedGrant(authSession, authContext, existingRefreshToken),
            RefreshingClient(),
            [],
            []);

        _contextEvaluator
            .Setup(e => e.EvaluateAuthorizationContext(It.IsAny<TenantDefinition>(), request))
            .Returns(authContext);
        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(TestTenant.Matched, authSession, authContext, request.ClientInfo, ExistingGrantId, null))
            .ReturnsAsync(CreateAccessToken());
        _refreshTokenService
            .Setup(s => s.CreateRefreshTokenAsync(
                TestTenant.Matched,
                authSession, authContext, request.ClientInfo, existingRefreshToken, ExistingGrantId))
            .ReturnsAsync((EncodedJsonWebToken?)null);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.True(result.TryGetSuccess(out var issued));
        Assert.Null(issued.RefreshToken);
        _refreshTokenService.Verify(
            s => s.TrySpendAsync(TestTenant.Matched, It.IsAny<Jwt.JsonWebToken>(), It.IsAny<ClientInfo>()), Times.Never);
    }

    // OpenID Connect Core 1.0 section 3.1.3.3: at_hash needs the access token.
    [Fact]
    public async Task ProcessAsync_ShouldPassAccessTokenJwtToIdTokenService()
    {
        var scopes = new[] { Scopes.OpenId };
        var request = CreateValidTokenRequest(scopes);
        var accessToken = CreateAccessToken();
        var idToken = CreateIdToken();
        var authContext = new AuthorizationContext(TestConstants.DefaultClientId, scopes, null);

        _contextEvaluator
            .Setup(e => e.EvaluateAuthorizationContext(It.IsAny<TenantDefinition>(), request))
            .Returns(authContext);

        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(
                TestTenant.Matched, It.IsAny<AuthSession>(),
                authContext,
                request.ClientInfo, null, It.IsAny<DateTimeOffset?>()))
            .ReturnsAsync(accessToken);

        _identityTokenService
            .Setup(s => s.CreateIdentityTokenAsync(TestTenant.Matched, IdentityTokenRequestArg.For(request.ClientInfo, false, null, accessToken.EncodedJwt, null, null, authContext)))
            .ReturnsAsync(idToken);

        await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        _identityTokenService.Verify(
            s => s.CreateIdentityTokenAsync(TestTenant.Matched, IdentityTokenRequestArg.For(request.ClientInfo, false, null, accessToken.EncodedJwt, null, null, authContext)),
            Times.Once);
    }

    // RFC 9449 section 7.1: a bound proof key makes token_type DPoP; the Bearer row guards non-DPoP clients.
    [Theory]
    [InlineData("test-jkt", TokenTypes.DPoP)]
    [InlineData(null, TokenTypes.Bearer)]
    public async Task ProcessAsync_TokenTypeReflectsProofKeyThumbprint(
        string? proofKeyThumbprint,
        string expectedTokenType)
    {
        var request = CreateValidTokenRequest([]);
        var accessToken = CreateAccessToken();
        var authContext = new AuthorizationContext(TestConstants.DefaultClientId, [], null)
        {
            ProofKeyThumbprint = proofKeyThumbprint,
        };

        _contextEvaluator
            .Setup(e => e.EvaluateAuthorizationContext(It.IsAny<TenantDefinition>(), request))
            .Returns(authContext);
        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(TestTenant.Matched, It.IsAny<AuthSession>(), authContext, request.ClientInfo, null, It.IsAny<DateTimeOffset?>()))
            .ReturnsAsync(accessToken);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.True(result.TryGetSuccess(out var tokenIssued));
        Assert.Equal(expectedTokenType, tokenIssued.TokenType);
    }

    // RFC 9449 section 5: a public client's refresh token keeps the proof-key binding, a confidential client's
    // drops it, as client authentication already constrains that one.
    [Theory]
    [InlineData(ClientAuthenticationMethods.None, "jkt-bound")]
    [InlineData(ClientAuthenticationMethods.ClientSecretBasic, null)]
    public async Task ProcessAsync_RefreshTokenIssuance_StripsThumbprintForConfidentialClient(
        string tokenEndpointAuthMethod,
        string? expectedRefreshContextThumbprint)
    {
        // The stored context carries the bound jkt, and offline_access makes the refresh-token branch fire.
        const string boundThumbprint = "jkt-bound";
        var tokenRequest = new TokenRequest { GrantType = GrantTypes.AuthorizationCode };
        var authSession = new AuthSession("user_123", "session_123", DateTimeOffset.UnixEpoch, "local");
        var storedContext = new AuthorizationContext(TestConstants.DefaultClientId, [Scopes.OfflineAccess], null)
        {
            ProofKeyThumbprint = boundThumbprint,
        };
        var authorizedGrant = new AuthorizedGrant(authSession, storedContext);
        var clientInfo = new ClientInfo(TestConstants.DefaultClientId)
        {
            TokenEndpointAuthMethod = tokenEndpointAuthMethod,
            OfflineAccess = OfflineAccess.ConsentRequired,
            AllowedGrantTypes = CodeAndRefreshGrants,
        };
        var request = new ValidTokenRequest(tokenRequest, authorizedGrant, clientInfo, [], []);

        var evaluatedContext = storedContext;
        var accessToken = CreateAccessToken();
        var refreshToken = CreateRefreshToken();

        _contextEvaluator
            .Setup(e => e.EvaluateAuthorizationContext(It.IsAny<TenantDefinition>(), request))
            .Returns(evaluatedContext);
        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(TestTenant.Matched, It.IsAny<AuthSession>(), evaluatedContext, clientInfo, NewGrantId, It.IsAny<DateTimeOffset?>()))
            .ReturnsAsync(accessToken);

        AuthorizationContext? capturedRefreshContext = null;
        _refreshTokenService
            .Setup(s => s.CreateRefreshTokenAsync(
                TestTenant.Matched, It.IsAny<AuthSession>(),
                It.IsAny<AuthorizationContext>(),
                clientInfo,
                It.IsAny<Jwt.JsonWebToken?>(), It.IsAny<string>()))
            .Callback<TenantDefinition, AuthSession, AuthorizationContext, ClientInfo, Jwt.JsonWebToken?, string>(
                (_, _, ctx, _, _, _) => capturedRefreshContext = ctx)
            .ReturnsAsync(refreshToken);

        await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.NotNull(capturedRefreshContext);
        Assert.Equal(expectedRefreshContextThumbprint, capturedRefreshContext.ProofKeyThumbprint);
    }
    // RFC 6749 section 4.4.3 and RFC 8693: neither grant returns a refresh or ID token, whatever the granted
    // scope; the strict mocks fail an unexpected mint.
    [Theory]
    [InlineData(GrantTypes.ClientCredentials)]
    [InlineData(GrantTypes.TokenExchange)]
    public async Task ProcessAsync_ClientCredentialsOrTokenExchange_DoesNotIssueRefreshOrIdToken(
        string grantType)
    {
        var scopes = new[] { Scopes.OpenId, Scopes.OfflineAccess };
        var tokenRequest = new TokenRequest { GrantType = grantType };
        var authorizedGrant = CreateAuthorizedGrant(scopes);
        var request = new ValidTokenRequest(
            tokenRequest,
            authorizedGrant,
            RefreshingClient(),
            [],
            []);
        var accessToken = CreateAccessToken();
        var authContext = new AuthorizationContext(TestConstants.DefaultClientId, scopes, null);

        _contextEvaluator
            .Setup(e => e.EvaluateAuthorizationContext(It.IsAny<TenantDefinition>(), request))
            .Returns(authContext);
        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(
                TestTenant.Matched, It.IsAny<AuthSession>(),
                authContext,
                request.ClientInfo, null, It.IsAny<DateTimeOffset?>()))
            .ReturnsAsync(accessToken);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.True(result.TryGetSuccess(out var tokenIssued));
        Assert.Null(tokenIssued.RefreshToken);
        Assert.Null(tokenIssued.IdToken);
        _refreshTokenService.VerifyNoOtherCalls();
        _identityTokenService.VerifyNoOtherCalls();
        _grantIdGenerator.Verify(g => g.GenerateGrantId(), Times.Never);
    }

    // RFC 9396 section 7 has the response name the details "assigned to the respective access token". The token
    // carries one entry and the context two, the only arrangement telling the two sources apart.
    [Fact]
    public async Task ProcessAsync_TokenNarrowedToItsAudience_ReturnsWhatTheTokenCarries()
    {
        var request = CreateValidTokenRequest([]);

        var issued = new JsonArray(new JsonObject { ["type"] = "payment_initiation" });
        var accessToken = CreateAccessToken();
        accessToken.Token.Payload.Json[Jwt.IanaClaimTypes.AuthorizationDetails] = issued;

        var granted = new JsonArray(
            new JsonObject { ["type"] = "payment_initiation" },
            new JsonObject { ["type"] = "account_information" });

        var authContext = new AuthorizationContext(TestConstants.DefaultClientId, [], null)
        {
            AuthorizationDetails = granted,
        };

        _contextEvaluator
            .Setup(e => e.EvaluateAuthorizationContext(It.IsAny<TenantDefinition>(), request))
            .Returns(authContext);

        _accessTokenService
            .Setup(svc => svc.CreateAccessTokenAsync(
                TestTenant.Matched, It.IsAny<AuthSession>(),
                authContext,
                request.ClientInfo, null, It.IsAny<DateTimeOffset?>()))
            .ReturnsAsync(accessToken);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.True(result.TryGetSuccess(out var tokenIssued));
        Assert.True(JsonNode.DeepEquals(tokenIssued.AuthorizationDetails, issued));

        // The control on the arrangement: the context really did carry more, so the assertion above is
        // about WHICH source was read rather than about two arrays that happened to agree.
        Assert.Equal(2, granted.Count);

        // Copied rather than shared, so nothing downstream can edit the claim inside the issued token.
        Assert.NotSame(issued, tokenIssued.AuthorizationDetails);
    }
}
