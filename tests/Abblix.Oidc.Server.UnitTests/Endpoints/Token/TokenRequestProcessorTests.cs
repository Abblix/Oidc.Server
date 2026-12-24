// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Collections.Generic;
using System.Text.Json.Nodes;
using System.Net.Http;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Token;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.RandomGenerators;
using Abblix.Oidc.Server.Features.Tokens.Formatters;
using Abblix.Oidc.Server.Features.Tokens;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Token;

/// <summary>
/// Unit tests for <see cref="TokenRequestProcessor"/> verifying token issuance logic
/// per OAuth 2.0 and OpenID Connect specifications.
/// </summary>
public class TokenRequestProcessorTests
{
    private readonly Mock<IAccessTokenService> _accessTokenService;
    private readonly Mock<IRefreshTokenService> _refreshTokenService;
    private readonly Mock<IIdentityTokenService> _identityTokenService;
    private readonly Mock<ITokenAuthorizationContextEvaluator> _contextEvaluator;
    private readonly Mock<IGrantIdGenerator> _grantIdGenerator;
    private readonly TokenRequestProcessor _processor;

    private const string NewGrantId = "grant_new";
    private const string ExistingGrantId = "grant_existing";
    private static readonly string[] CodeAndRefreshGrants = [GrantTypes.AuthorizationCode, GrantTypes.RefreshToken];

    public TokenRequestProcessorTests()
    {
        // A host's own service, which implements only the member told neither the family nor the latest expiry
        _accessTokenService = new Mock<IAccessTokenService>(MockBehavior.Strict);
        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(
                It.IsAny<AuthSession>(),
                It.IsAny<AuthorizationContext>(),
                It.IsAny<ClientInfo>(),
                It.IsAny<string?>(),
                It.IsAny<DateTimeOffset?>()))
            .CallBase();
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
        DateTimeOffset.UtcNow,
        "local");

    private static AuthorizedGrant CreateAuthorizedGrant(string[] scopes) => new(
        CreateAuthSession(),
        new AuthorizationContext(TestConstants.DefaultClientId, scopes, null));

    private static ClientInfo RefreshingClient() => new(TestConstants.DefaultClientId)
    {
        OfflineAccessAllowed = true,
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

    private static EncodedJsonWebToken CreateAccessToken() => new(
        new Jwt.JsonWebToken(),
        "access_token_jwt");

    private static EncodedJsonWebToken CreateRefreshToken() => new(
        new Jwt.JsonWebToken(),
        "refresh_token_jwt");

    private static EncodedJsonWebToken CreateIdToken() => new(
        new Jwt.JsonWebToken(),
        "id_token_jwt");

    /// <summary>
    /// Verifies access token is always created.
    /// Per OAuth 2.0, access token is mandatory in token response.
    /// </summary>
    [Fact]
    public async Task ProcessAsync_ShouldAlwaysCreateAccessToken()
    {
        // Arrange
        var request = CreateValidTokenRequest([]);
        var accessToken = CreateAccessToken();
        var authContext = new AuthorizationContext(TestConstants.DefaultClientId, [], null);

        _contextEvaluator
            .Setup(e => e.EvaluateAuthorizationContext(request))
            .Returns(authContext);

        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(
                It.IsAny<AuthSession>(),
                authContext,
                request.ClientInfo, It.IsAny<string?>(), It.IsAny<DateTimeOffset?>()))
            .ReturnsAsync(accessToken);

        // Act
        var result = await _processor.ProcessAsync(request);

        // Assert
        Assert.True(result.TryGetSuccess(out var tokenIssued));
        Assert.Same(accessToken, tokenIssued.AccessToken);
        _accessTokenService.Verify(
            s => s.CreateAccessTokenAsync(
                It.IsAny<AuthSession>(),
                authContext,
                request.ClientInfo, It.IsAny<string?>(), It.IsAny<DateTimeOffset?>()),
            Times.Once);
    }

    [Theory]
    [InlineData(0, GrantTypes.TokenExchange, ErrorCodes.InvalidRequest)]
    [InlineData(-60, GrantTypes.TokenExchange, ErrorCodes.InvalidRequest)]
    [InlineData(0, GrantTypes.RefreshToken, ErrorCodes.InvalidGrant)]
    [InlineData(-60, GrantTypes.AuthorizationCode, ErrorCodes.InvalidGrant)]
    public async Task ProcessAsync_TokenMintedAlreadyExpired_RefusesTheGrant(
        int lifetimeSeconds, string grantType, string expectedError)
    {
        var request = CreateValidTokenRequest([]);
        request = request with { Model = request.Model with { GrantType = grantType } };
        ExpectAccessToken(request, DateTimeOffset.UtcNow, TimeSpan.FromSeconds(lifetimeSeconds));

        var result = await _processor.ProcessAsync(request);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(expectedError, error.Error);
    }

    [Fact]
    public async Task ProcessAsync_ReportsTheLifetimeTheTokenCarries()
    {
        var request = CreateValidTokenRequest([]);
        ExpectAccessToken(request, DateTimeOffset.UtcNow, TimeSpan.FromSeconds(90));

        var result = await _processor.ProcessAsync(request);

        Assert.True(result.TryGetSuccess(out var issued));
        Assert.Equal(TimeSpan.FromSeconds(90), issued.ExpiresIn);
    }

    // The family travels in the session's own claims to a service that is not told it.
    [Theory]
    [InlineData("the-family")]
    [InlineData(null)]
    public async Task ProcessAsync_AHostsOwnService_WritesTheFamilyFromTheSession(string? grantId)
    {
        var request = CreateValidTokenRequest([]);
        request = request with { AuthorizedGrant = request.AuthorizedGrant with { GrantId = grantId } };
        AuthSession? written = null;
        ExpectAccessToken(request, DateTimeOffset.UtcNow, TimeSpan.FromMinutes(1), session => written = session);

        var result = await _processor.ProcessAsync(request);

        Assert.True(result.TryGetSuccess(out _));
        Assert.Equal(grantId, written!.AdditionalClaims?[JwtClaimTypes.GrantId]?.GetValue<string>());
    }

    private void ExpectAccessToken(
        ValidTokenRequest request, DateTimeOffset issuedAt, TimeSpan lifetime, Action<AuthSession>? written = null)
    {
        var authContext = new AuthorizationContext(TestConstants.DefaultClientId, [], null);
        _contextEvaluator
            .Setup(e => e.EvaluateAuthorizationContext(request))
            .Returns(authContext);
        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(It.IsAny<AuthSession>(), authContext, request.ClientInfo))
            .Callback<AuthSession, AuthorizationContext, ClientInfo>((session, _, _) => written?.Invoke(session))
            .ReturnsAsync(new EncodedJsonWebToken(
                new Jwt.JsonWebToken { Payload = { IssuedAt = issuedAt, ExpiresAt = issuedAt + lifetime } },
                "access_token_jwt"));
    }

    /// <summary>
    /// Verifies ID token is created when openid scope present.
    /// Per OIDC Core Section 3.1.3.3, ID token MUST be returned for openid scope.
    /// </summary>
    [Fact]
    public async Task ProcessAsync_WithOpenIdScope_ShouldCreateIdToken()
    {
        // Arrange
        var scopes = new[] { Scopes.OpenId };
        var request = CreateValidTokenRequest(scopes);
        var accessToken = CreateAccessToken();
        var idToken = CreateIdToken();
        var authContext = new AuthorizationContext(TestConstants.DefaultClientId, scopes, null);

        _contextEvaluator
            .Setup(e => e.EvaluateAuthorizationContext(request))
            .Returns(authContext);

        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(
                It.IsAny<AuthSession>(),
                authContext,
                request.ClientInfo, It.IsAny<string?>(), It.IsAny<DateTimeOffset?>()))
            .ReturnsAsync(accessToken);

        _identityTokenService
            .Setup(s => s.CreateIdentityTokenAsync(
                It.IsAny<AuthSession>(),
                authContext,
                request.ClientInfo,
                false,
                null,
                accessToken.EncodedJwt))
            .ReturnsAsync(idToken);

        // Act
        var result = await _processor.ProcessAsync(request);

        // Assert
        Assert.True(result.TryGetSuccess(out var tokenIssued));
        Assert.Same(idToken, tokenIssued.IdToken);
        _identityTokenService.Verify(
            s => s.CreateIdentityTokenAsync(
                It.IsAny<AuthSession>(),
                authContext,
                request.ClientInfo,
                false,
                null,
                accessToken.EncodedJwt),
            Times.Once);
    }

    /// <summary>
    /// Verifies refresh token is created when offline_access scope present.
    /// Per OIDC Core Section 11, offline_access scope requests refresh token.
    /// </summary>
    [Fact]
    public async Task ProcessAsync_WithOfflineAccessScope_ShouldCreateRefreshToken()
    {
        // Arrange
        var scopes = new[] { Scopes.OfflineAccess };
        var request = CreateValidTokenRequest(scopes);
        var accessToken = CreateAccessToken();
        var refreshToken = CreateRefreshToken();
        var authContext = new AuthorizationContext(TestConstants.DefaultClientId, scopes, null);

        _contextEvaluator
            .Setup(e => e.EvaluateAuthorizationContext(request))
            .Returns(authContext);

        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(
                It.IsAny<AuthSession>(),
                authContext,
                request.ClientInfo, It.IsAny<string?>(), It.IsAny<DateTimeOffset?>()))
            .ReturnsAsync(accessToken);

        _refreshTokenService
            .Setup(s => s.CreateRefreshTokenAsync(
                It.IsAny<AuthSession>(),
                It.IsAny<AuthorizationContext>(),
                request.ClientInfo,
                null, It.IsAny<string>()))
            .ReturnsAsync(refreshToken);

        // Act
        var result = await _processor.ProcessAsync(request);

        // Assert
        Assert.True(result.TryGetSuccess(out var tokenIssued));
        Assert.Same(refreshToken, tokenIssued.RefreshToken);
        _refreshTokenService.Verify(
            s => s.CreateRefreshTokenAsync(
                It.IsAny<AuthSession>(),
                It.IsAny<AuthorizationContext>(),
                request.ClientInfo,
                null, It.IsAny<string>()),
            Times.Once);
    }

    /// <summary>
    /// A push delivery's ID Token is built with the refresh token that was just minted, not without one.
    /// </summary>
    /// <remarks>
    /// The ORDER is the thing under test. The refresh token is minted a few lines above the ID Token and
    /// read out of the response, so assembling the bindings anywhere earlier hands the token service a
    /// null refresh token - and CIBA Core 1.0 Section 10.3.1 requires the hash of it in push mode
    /// whenever one is sent. Hoisting that assembly above the mint compiles, and without this row the
    /// whole solution stays green while every push notification carrying a refresh token silently drops
    /// the claim.
    /// <para>
    /// Asserted on what the token service RECEIVES rather than on what comes back, because the claim is
    /// written inside that service and a response-level assertion would pass on a binding built from
    /// nothing.
    /// </para>
    /// </remarks>
    [Fact]
    public async Task ProcessAsync_ForAPushDelivery_BindsTheRefreshTokenThatWasJustMinted()
    {
        // Arrange
        var scopes = new[] { Scopes.OpenId, Scopes.OfflineAccess };
        var request = CreateValidTokenRequest(scopes) with { PushDeliveryOf = "the-auth-req-id" };
        var accessToken = CreateAccessToken();
        var refreshToken = CreateRefreshToken();
        var idToken = CreateIdToken();
        var authContext = new AuthorizationContext(TestConstants.DefaultClientId, scopes, null);

        _contextEvaluator
            .Setup(e => e.EvaluateAuthorizationContext(request))
            .Returns(authContext);

        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(
                It.IsAny<AuthSession>(),
                authContext,
                request.ClientInfo, It.IsAny<string?>(), It.IsAny<DateTimeOffset?>()))
            .ReturnsAsync(accessToken);

        _refreshTokenService
            .Setup(s => s.CreateRefreshTokenAsync(
                It.IsAny<AuthSession>(),
                It.IsAny<AuthorizationContext>(),
                request.ClientInfo,
                null, It.IsAny<string>()))
            .ReturnsAsync(refreshToken);

        PushDeliveryBindings? captured = null;
        _identityTokenService
            .Setup(s => s.CreateIdentityTokenAsync(
                It.IsAny<AuthSession>(),
                authContext,
                request.ClientInfo,
                false,
                null,
                accessToken.EncodedJwt,
                It.IsAny<PushDeliveryBindings?>()))
            .Callback((AuthSession _, AuthorizationContext _, ClientInfo _, bool _, string? _, string? _,
                PushDeliveryBindings? bindings) => captured = bindings)
            .ReturnsAsync(idToken);

        // Act
        await _processor.ProcessAsync(request);

        // Assert
        Assert.NotNull(captured);
        Assert.Equal("the-auth-req-id", captured!.AuthenticationRequestId);
        Assert.Equal(refreshToken.EncodedJwt, captured.RefreshToken);
    }

    /// <summary>
    /// Without a push delivery the token service is handed no bindings at all.
    /// </summary>
    /// <remarks>
    /// The control for the row above: the same scopes and the same refresh token, and the only difference
    /// is that nobody declared a push. Section 10.3.1 requires these claims in push mode, and a poll or
    /// ping client holds the identifier already.
    /// <para>
    /// It is not the only thing holding that property, and calling it "the control" without this would
    /// overstate it. Building the bindings unconditionally turns four rows red: this one and three that
    /// predate the branch, whose Moq setups name the six-argument call and so bake in a null binding.
    /// What this row adds is saying the property out loud, where those three hold it as a side effect
    /// of how they were arranged.
    /// </para>
    /// </remarks>
    [Fact]
    public async Task ProcessAsync_WithoutAPushDelivery_PassesNoBindings()
    {
        // Arrange
        var scopes = new[] { Scopes.OpenId, Scopes.OfflineAccess };
        var request = CreateValidTokenRequest(scopes);
        var accessToken = CreateAccessToken();
        var refreshToken = CreateRefreshToken();
        var idToken = CreateIdToken();
        var authContext = new AuthorizationContext(TestConstants.DefaultClientId, scopes, null);

        _contextEvaluator
            .Setup(e => e.EvaluateAuthorizationContext(request))
            .Returns(authContext);

        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(
                It.IsAny<AuthSession>(),
                authContext,
                request.ClientInfo, It.IsAny<string?>(), It.IsAny<DateTimeOffset?>()))
            .ReturnsAsync(accessToken);

        _refreshTokenService
            .Setup(s => s.CreateRefreshTokenAsync(
                It.IsAny<AuthSession>(),
                It.IsAny<AuthorizationContext>(),
                request.ClientInfo,
                null, It.IsAny<string>()))
            .ReturnsAsync(refreshToken);

        var captured = new PushDeliveryBindings("not-set", null);
        _identityTokenService
            .Setup(s => s.CreateIdentityTokenAsync(
                It.IsAny<AuthSession>(),
                authContext,
                request.ClientInfo,
                false,
                null,
                accessToken.EncodedJwt,
                It.IsAny<PushDeliveryBindings?>()))
            .Callback((AuthSession _, AuthorizationContext _, ClientInfo _, bool _, string? _, string? _,
                PushDeliveryBindings? bindings) => captured = bindings!)
            .ReturnsAsync(idToken);

        // Act
        await _processor.ProcessAsync(request);

        // Assert. Seeded with a non-null value first, so "nothing was passed" cannot be confused with
        // "the callback never ran".
        Assert.Null(captured);
    }

    /// <summary>
    /// Verifies both ID token and refresh token are created with both scopes.
    /// Tests complete OIDC flow with offline access.
    /// </summary>
    [Fact]
    public async Task ProcessAsync_WithBothScopes_ShouldCreateAllTokens()
    {
        // Arrange
        var scopes = new[] { Scopes.OpenId, Scopes.OfflineAccess };
        var request = CreateValidTokenRequest(scopes);
        var accessToken = CreateAccessToken();
        var refreshToken = CreateRefreshToken();
        var idToken = CreateIdToken();
        var authContext = new AuthorizationContext(TestConstants.DefaultClientId, scopes, null);

        _contextEvaluator
            .Setup(e => e.EvaluateAuthorizationContext(request))
            .Returns(authContext);

        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(
                It.IsAny<AuthSession>(),
                authContext,
                request.ClientInfo, It.IsAny<string?>(), It.IsAny<DateTimeOffset?>()))
            .ReturnsAsync(accessToken);

        _refreshTokenService
            .Setup(s => s.CreateRefreshTokenAsync(
                It.IsAny<AuthSession>(),
                It.IsAny<AuthorizationContext>(),
                request.ClientInfo,
                null, It.IsAny<string>()))
            .ReturnsAsync(refreshToken);

        _identityTokenService
            .Setup(s => s.CreateIdentityTokenAsync(
                It.IsAny<AuthSession>(),
                authContext,
                request.ClientInfo,
                false,
                null,
                accessToken.EncodedJwt))
            .ReturnsAsync(idToken);

        // Act
        var result = await _processor.ProcessAsync(request);

        // Assert
        Assert.True(result.TryGetSuccess(out var tokenIssued));
        Assert.Same(accessToken, tokenIssued.AccessToken);
        Assert.Same(refreshToken, tokenIssued.RefreshToken);
        Assert.Same(idToken, tokenIssued.IdToken);
    }

    /// <summary>
    /// Verifies no ID token created without openid scope.
    /// Per OIDC spec, ID token only issued when openid scope requested.
    /// </summary>
    [Fact]
    public async Task ProcessAsync_WithoutOpenIdScope_ShouldNotCreateIdToken()
    {
        // Arrange
        var scopes = new[] { "api.read" };
        var request = CreateValidTokenRequest(scopes);
        var accessToken = CreateAccessToken();
        var authContext = new AuthorizationContext(TestConstants.DefaultClientId, scopes, null);

        _contextEvaluator
            .Setup(e => e.EvaluateAuthorizationContext(request))
            .Returns(authContext);

        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(
                It.IsAny<AuthSession>(),
                authContext,
                request.ClientInfo, It.IsAny<string?>(), It.IsAny<DateTimeOffset?>()))
            .ReturnsAsync(accessToken);

        // Act
        var result = await _processor.ProcessAsync(request);

        // Assert
        Assert.True(result.TryGetSuccess(out var tokenIssued));
        Assert.Null(tokenIssued.IdToken);
        _identityTokenService.VerifyNoOtherCalls();
    }

    /// <summary>
    /// Verifies no refresh token created without offline_access scope.
    /// Per OAuth 2.0, refresh token is optional and depends on authorization.
    /// </summary>
    [Fact]
    public async Task ProcessAsync_WithoutOfflineAccessScope_ShouldNotCreateRefreshToken()
    {
        // Arrange
        var scopes = new[] { "api.read" };
        var request = CreateValidTokenRequest(scopes);
        var accessToken = CreateAccessToken();
        var authContext = new AuthorizationContext(TestConstants.DefaultClientId, scopes, null);

        _contextEvaluator
            .Setup(e => e.EvaluateAuthorizationContext(request))
            .Returns(authContext);

        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(
                It.IsAny<AuthSession>(),
                authContext,
                request.ClientInfo, It.IsAny<string?>(), It.IsAny<DateTimeOffset?>()))
            .ReturnsAsync(accessToken);

        // Act
        var result = await _processor.ProcessAsync(request);

        // Assert
        Assert.True(result.TryGetSuccess(out var tokenIssued));
        Assert.Null(tokenIssued.RefreshToken);
        _refreshTokenService.VerifyNoOtherCalls();
    }

    /// <summary>
    /// Verifies token type is Bearer.
    /// Per RFC 6750, Bearer token type is standard for OAuth 2.0.
    /// </summary>
    [Fact]
    public async Task ProcessAsync_ShouldReturnBearerTokenType()
    {
        // Arrange
        var request = CreateValidTokenRequest([]);
        var accessToken = CreateAccessToken();
        var authContext = new AuthorizationContext(TestConstants.DefaultClientId, [], null);

        _contextEvaluator
            .Setup(e => e.EvaluateAuthorizationContext(request))
            .Returns(authContext);

        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(
                It.IsAny<AuthSession>(),
                authContext,
                request.ClientInfo, It.IsAny<string?>(), It.IsAny<DateTimeOffset?>()))
            .ReturnsAsync(accessToken);

        // Act
        var result = await _processor.ProcessAsync(request);

        // Assert
        Assert.True(result.TryGetSuccess(out var tokenIssued));
        Assert.Equal(TokenTypes.Bearer, tokenIssued.TokenType);
    }

    /// <summary>
    /// Verifies expires_in is set from client configuration.
    /// Per OAuth 2.0 Section 5.1, expires_in indicates token lifetime.
    /// </summary>
    [Fact]
    public async Task ProcessAsync_ShouldSetExpiresInFromClientInfo()
    {
        // Arrange
        var request = CreateValidTokenRequest([]);
        var accessToken = CreateAccessToken();
        var authContext = new AuthorizationContext(TestConstants.DefaultClientId, [], null);

        _contextEvaluator
            .Setup(e => e.EvaluateAuthorizationContext(request))
            .Returns(authContext);

        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(
                It.IsAny<AuthSession>(),
                authContext,
                request.ClientInfo, It.IsAny<string?>(), It.IsAny<DateTimeOffset?>()))
            .ReturnsAsync(accessToken);

        // Act
        var result = await _processor.ProcessAsync(request);

        // Assert
        Assert.True(result.TryGetSuccess(out var tokenIssued));
        Assert.Equal(request.ClientInfo.AccessTokenExpiresIn, tokenIssued.ExpiresIn);
    }

    /// <summary>
    /// Verifies context evaluator is called to build authorization context.
    /// Tests processor delegates context evaluation to specialized service.
    /// </summary>
    [Fact]
    public async Task ProcessAsync_ShouldEvaluateAuthorizationContext()
    {
        // Arrange
        var request = CreateValidTokenRequest([]);
        var accessToken = CreateAccessToken();
        var authContext = new AuthorizationContext(TestConstants.DefaultClientId, [], null);

        _contextEvaluator
            .Setup(e => e.EvaluateAuthorizationContext(request))
            .Returns(authContext);

        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(
                It.IsAny<AuthSession>(),
                authContext,
                request.ClientInfo, It.IsAny<string?>(), It.IsAny<DateTimeOffset?>()))
            .ReturnsAsync(accessToken);

        // Act
        await _processor.ProcessAsync(request);

        // Assert
        _contextEvaluator.Verify(
            e => e.EvaluateAuthorizationContext(request),
            Times.Once);
    }

    /// <summary>
    /// Verifies AuthSession is passed to token services.
    /// Tests correct parameter flow from authorized grant to services.
    /// </summary>
    [Fact]
    public async Task ProcessAsync_ShouldPassAuthSessionToServices()
    {
        // Arrange
        var request = CreateValidTokenRequest([]);
        var accessToken = CreateAccessToken();
        var authContext = new AuthorizationContext(TestConstants.DefaultClientId, [], null);

        _contextEvaluator
            .Setup(e => e.EvaluateAuthorizationContext(request))
            .Returns(authContext);

        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(
                request.AuthorizedGrant.AuthSession,
                authContext,
                request.ClientInfo, It.IsAny<string?>(), It.IsAny<DateTimeOffset?>()))
            .ReturnsAsync(accessToken);

        // Act
        await _processor.ProcessAsync(request);

        // Assert
        _accessTokenService.Verify(
            s => s.CreateAccessTokenAsync(
                request.AuthorizedGrant.AuthSession,
                authContext,
                request.ClientInfo, It.IsAny<string?>(), It.IsAny<DateTimeOffset?>()),
            Times.Once);
    }

    /// <summary>
    /// A rotating refresh token its service no longer renews is answered with invalid_grant.
    /// </summary>
    [Fact]
    public async Task ProcessAsync_RotatingTokenThatIsNotRenewed_ReturnsInvalidGrant()
    {
        var presented = new Jwt.JsonWebToken { Payload = { GrantId = ExistingGrantId } };
        var authContext = new AuthorizationContext(TestConstants.DefaultClientId, [Scopes.OfflineAccess], null);
        var request = new ValidTokenRequest(
            CreateTokenRequest(),
            new RefreshTokenAuthorizedGrant(CreateAuthSession(), authContext, presented),
            new ClientInfo(TestConstants.DefaultClientId)
            {
                OfflineAccessAllowed = true,
                AllowedGrantTypes = [GrantTypes.RefreshToken],
            },
            [],
            []);
        _contextEvaluator.Setup(e => e.EvaluateAuthorizationContext(request)).Returns(authContext);
        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(
                It.IsAny<AuthSession>(), authContext, request.ClientInfo, ExistingGrantId, null))
            .ReturnsAsync(CreateAccessToken());
        _refreshTokenService.Setup(s => s.Rotates(presented, request.ClientInfo)).Returns(true);
        _refreshTokenService
            .Setup(s => s.CreateRefreshTokenAsync(
                It.IsAny<AuthSession>(), It.IsAny<AuthorizationContext>(), request.ClientInfo, presented, ExistingGrantId))
            .ReturnsAsync((EncodedJsonWebToken?)null);

        var result = await _processor.ProcessAsync(request);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidGrant, error.Error);
    }

    /// <summary>
    /// Verifies refresh token service receives existing refresh token for rotation.
    /// Per RFC 6749 Section 6, refresh token rotation improves security.
    /// </summary>
    [Fact]
    public async Task ProcessAsync_WithRefreshTokenGrant_ShouldPassRefreshTokenToService()
    {
        // Arrange
        var scopes = new[] { Scopes.OfflineAccess };
        var existingRefreshToken = new Jwt.JsonWebToken();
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
            .Setup(e => e.EvaluateAuthorizationContext(request))
            .Returns(authContext);

        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(
                authSession,
                authContext,
                request.ClientInfo, It.IsAny<string?>(), It.IsAny<DateTimeOffset?>()))
            .ReturnsAsync(accessToken);

        _refreshTokenService
            .Setup(s => s.CreateRefreshTokenAsync(
                authSession,
                authContext,
                request.ClientInfo,
                existingRefreshToken, It.IsAny<string>()))
            .ReturnsAsync(newRefreshToken);

        _refreshTokenService
            .Setup(s => s.TrySpendAsync(existingRefreshToken, request.ClientInfo))
            .ReturnsAsync(true);

        // Act
        var result = await _processor.ProcessAsync(request);

        // Assert
        Assert.True(result.TryGetSuccess(out var tokenIssued));
        Assert.Same(newRefreshToken, tokenIssued.RefreshToken);
        _refreshTokenService.Verify(
            s => s.CreateRefreshTokenAsync(
                authSession,
                authContext,
                request.ClientInfo,
                existingRefreshToken, It.IsAny<string>()),
            Times.Once);
    }

    /// <summary>
    /// Verifies access token JWT is passed to ID token service.
    /// Per OIDC Core Section 3.1.3.3, at_hash claim requires access token.
    /// </summary>
    [Fact]
    public async Task ProcessAsync_ShouldPassAccessTokenJwtToIdTokenService()
    {
        // Arrange
        var scopes = new[] { Scopes.OpenId };
        var request = CreateValidTokenRequest(scopes);
        var accessToken = CreateAccessToken();
        var idToken = CreateIdToken();
        var authContext = new AuthorizationContext(TestConstants.DefaultClientId, scopes, null);

        _contextEvaluator
            .Setup(e => e.EvaluateAuthorizationContext(request))
            .Returns(authContext);

        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(
                It.IsAny<AuthSession>(),
                authContext,
                request.ClientInfo, It.IsAny<string?>(), It.IsAny<DateTimeOffset?>()))
            .ReturnsAsync(accessToken);

        _identityTokenService
            .Setup(s => s.CreateIdentityTokenAsync(
                It.IsAny<AuthSession>(),
                authContext,
                request.ClientInfo,
                false,
                null,
                accessToken.EncodedJwt))
            .ReturnsAsync(idToken);

        // Act
        await _processor.ProcessAsync(request);

        // Assert
        _identityTokenService.Verify(
            s => s.CreateIdentityTokenAsync(
                It.IsAny<AuthSession>(),
                authContext,
                request.ClientInfo,
                false,
                null,
                accessToken.EncodedJwt),
            Times.Once);
    }

    /// <summary>
    /// Verifies the RFC 9449 §7.1 token-type contract: an authorization context carrying a
    /// DPoP proof-key thumbprint produces <c>token_type: "DPoP"</c> (so the client sends a
    /// DPoP proof on every resource-server request); absent the thumbprint, the response
    /// advertises <c>token_type: "Bearer"</c>. The Bearer row is the regression guard for
    /// non-DPoP clients.
    /// </summary>
    [Theory]
    [InlineData("test-jkt", TokenTypes.DPoP)]
    [InlineData(null, TokenTypes.Bearer)]
    public async Task ProcessAsync_TokenTypeReflectsProofKeyThumbprint(
        string? proofKeyThumbprint,
        string expectedTokenType)
    {
        // Arrange
        var request = CreateValidTokenRequest([]);
        var accessToken = CreateAccessToken();
        var authContext = new AuthorizationContext(TestConstants.DefaultClientId, [], null)
        {
            ProofKeyThumbprint = proofKeyThumbprint,
        };

        _contextEvaluator
            .Setup(e => e.EvaluateAuthorizationContext(request))
            .Returns(authContext);
        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(It.IsAny<AuthSession>(), authContext, request.ClientInfo, It.IsAny<string?>(), It.IsAny<DateTimeOffset?>()))
            .ReturnsAsync(accessToken);

        // Act
        var result = await _processor.ProcessAsync(request);

        // Assert
        Assert.True(result.TryGetSuccess(out var tokenIssued));
        Assert.Equal(expectedTokenType, tokenIssued.TokenType);
    }

    /// <summary>
    /// Verifies the RFC 9449 §5 split: a public client's refresh token inherits the
    /// committed proof-key thumbprint (the binding survives rotation, so the client
    /// must keep presenting matching proofs); a confidential client's refresh token
    /// is stripped of the binding because client authentication already
    /// sender-constrains it, and forcing further DPoP proofs at refresh time would
    /// violate the spec.
    /// </summary>
    [Theory]
    [InlineData(ClientAuthenticationMethods.None, "jkt-bound")]
    [InlineData(ClientAuthenticationMethods.ClientSecretBasic, null)]
    public async Task ProcessAsync_RefreshTokenIssuance_StripsThumbprintForConfidentialClient(
        string tokenEndpointAuthMethod,
        string? expectedRefreshContextThumbprint)
    {
        // Arrange - set up a grant whose stored context carries the bound jkt and an
        // offline_access scope so the refresh-token branch fires.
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
            OfflineAccessAllowed = true,
            AllowedGrantTypes = CodeAndRefreshGrants,
            TokenEndpointAuthMethod = tokenEndpointAuthMethod,
        };
        var request = new ValidTokenRequest(tokenRequest, authorizedGrant, clientInfo, [], []);

        var evaluatedContext = storedContext;
        var accessToken = CreateAccessToken();
        var refreshToken = CreateRefreshToken();

        _contextEvaluator
            .Setup(e => e.EvaluateAuthorizationContext(request))
            .Returns(evaluatedContext);
        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(It.IsAny<AuthSession>(), evaluatedContext, clientInfo, It.IsAny<string?>(), It.IsAny<DateTimeOffset?>()))
            .ReturnsAsync(accessToken);

        AuthorizationContext? capturedRefreshContext = null;
        _refreshTokenService
            .Setup(s => s.CreateRefreshTokenAsync(
                It.IsAny<AuthSession>(),
                It.IsAny<AuthorizationContext>(),
                clientInfo,
                It.IsAny<Jwt.JsonWebToken?>(), It.IsAny<string>()))
            .Callback<AuthSession, AuthorizationContext, ClientInfo, Jwt.JsonWebToken?, string>(
                (_, ctx, _, _, _) => capturedRefreshContext = ctx)
            .ReturnsAsync(refreshToken);

        // Act
        await _processor.ProcessAsync(request);

        // Assert
        Assert.NotNull(capturedRefreshContext);
        Assert.Equal(expectedRefreshContextThumbprint, capturedRefreshContext.ProofKeyThumbprint);
    }
    /// <summary>
    /// RFC 6749 §4.4.3 and RFC 8693: neither the client_credentials grant nor a token exchange
    /// may return a refresh token or an ID token, even when offline_access / openid end up in the
    /// granted scope. The strict mocks make an unexpected refresh/ID mint fail the test.
    /// </summary>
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
            .Setup(e => e.EvaluateAuthorizationContext(request))
            .Returns(authContext);
        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(
                It.IsAny<AuthSession>(),
                authContext,
                request.ClientInfo, It.IsAny<string?>(), It.IsAny<DateTimeOffset?>()))
            .ReturnsAsync(accessToken);

        var result = await _processor.ProcessAsync(request);

        Assert.True(result.TryGetSuccess(out var tokenIssued));
        Assert.Null(tokenIssued.RefreshToken);
        Assert.Null(tokenIssued.IdToken);
        _refreshTokenService.VerifyNoOtherCalls();
        _identityTokenService.VerifyNoOtherCalls();
    }

    /// <summary>
    /// RFC 6749 §5.2/§6: a refresh request whose scope is disjoint from the granted scope must be
    /// rejected with invalid_scope rather than answered with a zero-scope access token.
    /// </summary>
    [Fact]
    public async Task ProcessAsync_RequestedScopeDisjointFromGrant_ReturnsInvalidScope()
    {
        var tokenRequest = new TokenRequest { GrantType = GrantTypes.RefreshToken };
        var authorizedGrant = CreateAuthorizedGrant([Scopes.OpenId, Scopes.Profile]);
        var request = new ValidTokenRequest(
            tokenRequest,
            authorizedGrant,
            new ClientInfo(TestConstants.DefaultClientId),
            [new ScopeDefinition(TestConstants.EmailScope)],
            []);
        var emptyScopeContext = new AuthorizationContext(TestConstants.DefaultClientId, [], null);

        _contextEvaluator
            .Setup(e => e.EvaluateAuthorizationContext(request))
            .Returns(emptyScopeContext);
        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(
                It.IsAny<AuthSession>(),
                emptyScopeContext,
                request.ClientInfo, It.IsAny<string?>(), It.IsAny<DateTimeOffset?>()))
            .ReturnsAsync(CreateAccessToken());

        var result = await _processor.ProcessAsync(request);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidScope, error.Error);
        _accessTokenService.VerifyNoOtherCalls();
    }

    /// <summary>
    /// RFC 8707 §2.2: a request for a resource the grant did carry but does not match (empty resource
    /// intersection over a grant that HELD resources) must be rejected with invalid_target rather than
    /// issuing a token whose audience silently falls back to the client id.
    /// </summary>
    [Fact]
    public async Task ProcessAsync_RequestedResourceDisjointFromGrant_ReturnsInvalidTarget()
    {
        var tokenRequest = new TokenRequest { GrantType = GrantTypes.RefreshToken };
        var grantContext = new AuthorizationContext(TestConstants.DefaultClientId, [Scopes.OpenId], null)
        {
            Resources = [new Uri("https://api.example/a")],
        };
        var authorizedGrant = new AuthorizedGrant(CreateAuthSession(), grantContext);
        var request = new ValidTokenRequest(
            tokenRequest,
            authorizedGrant,
            new ClientInfo(TestConstants.DefaultClientId),
            [],
            [new ResourceDefinition(new Uri("https://api.example/b"))]);
        // Empty scope so the pre-fix path issues a clean success (audience falls back to client_id),
        // making the RED a real invalid_target assertion rather than an incidental id-token mint.
        var evaluated = new AuthorizationContext(TestConstants.DefaultClientId, [], null)
        {
            Resources = null,
        };

        _contextEvaluator
            .Setup(e => e.EvaluateAuthorizationContext(request))
            .Returns(evaluated);
        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(
                It.IsAny<AuthSession>(),
                evaluated,
                request.ClientInfo, It.IsAny<string?>(), It.IsAny<DateTimeOffset?>()))
            .ReturnsAsync(CreateAccessToken());

        var result = await _processor.ProcessAsync(request);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidTarget, error.Error);
        _accessTokenService.VerifyNoOtherCalls();
    }

    /// <summary>
    /// The token response names the authorization_details the access token actually carries.
    /// </summary>
    /// <remarks>
    /// RFC 9396 section 7 asks for the details "as granted by the resource owner and assigned to the
    /// respective access token", and lets the server OMIT values rather than name more than the token
    /// holds. The two sources diverge as soon as a deployment narrows the claim to the audience it minted
    /// the token for: the context still holds every granted entry, so a response built from it advertises
    /// the ones the token no longer names. The client then sends that token to a location its own claim
    /// does not carry, and the resource server's refusal arrives looking like a bad token.
    ///
    /// The context carries two entries here and the token one, which is the only arrangement that can
    /// tell the two sources apart. A fixture where they agree passes over the defect entirely.
    /// </remarks>
    [Fact]
    public async Task ProcessAsync_TokenNarrowedToItsAudience_ReturnsWhatTheTokenCarries()
    {
        var request = CreateValidTokenRequest([]);

        var issued = new JsonArray(new JsonObject { ["type"] = "payment_initiation" });
        var accessToken = new EncodedJsonWebToken(new Jwt.JsonWebToken(), "access_token_jwt");
        accessToken.Token.Payload.Json[Jwt.IanaClaimTypes.AuthorizationDetails] = issued;

        var granted = new JsonArray(
            new JsonObject { ["type"] = "payment_initiation" },
            new JsonObject { ["type"] = "account_information" });

        var authContext = new AuthorizationContext(TestConstants.DefaultClientId, [], null)
        {
            AuthorizationDetails = granted,
        };

        _contextEvaluator
            .Setup(e => e.EvaluateAuthorizationContext(request))
            .Returns(authContext);

        _accessTokenService
            .Setup(svc => svc.CreateAccessTokenAsync(
                It.IsAny<AuthSession>(),
                authContext,
                request.ClientInfo,
                null,
                null))
            .ReturnsAsync(accessToken);

        var result = await _processor.ProcessAsync(request);

        Assert.True(result.TryGetSuccess(out var tokenIssued));
        Assert.True(JsonNode.DeepEquals(tokenIssued.AuthorizationDetails, issued));

        // The control on the arrangement: the context really did carry more, so the assertion above is
        // about WHICH source was read rather than about two arrays that happened to agree.
        Assert.Equal(2, granted.Count);

        // Copied rather than shared, so nothing downstream can edit the claim inside the issued token.
        Assert.NotSame(issued, tokenIssued.AuthorizationDetails);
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
            .Setup(e => e.EvaluateAuthorizationContext(request))
            .Returns(authContext);
        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(authSession, authContext, request.ClientInfo, NewGrantId, null))
            .ReturnsAsync(CreateAccessToken());
        _refreshTokenService
            .Setup(s => s.TrySpendAsync(legacyRefreshToken, request.ClientInfo))
            .ReturnsAsync(true);

        _refreshTokenService
            .Setup(s => s.CreateRefreshTokenAsync(
                authSession, authContext, request.ClientInfo, legacyRefreshToken, NewGrantId))
            .ReturnsAsync(newRefreshToken);

        var result = await _processor.ProcessAsync(request);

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
            .Setup(e => e.EvaluateAuthorizationContext(request))
            .Returns(narrowedContext);
        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(authSession, narrowedContext, request.ClientInfo, ExistingGrantId, null))
            .ReturnsAsync(accessToken);
        _identityTokenService
            .Setup(s => s.CreateIdentityTokenAsync(authSession, narrowedContext, request.ClientInfo, false, null, accessToken.EncodedJwt, null))
            .ReturnsAsync(CreateIdToken());
        _refreshTokenService
            .Setup(s => s.Rotates(existingRefreshToken, request.ClientInfo))
            .Returns(false);

        var result = await _processor.ProcessAsync(request);

        Assert.True(result.TryGetSuccess(out var tokenIssued));
        Assert.Same(accessToken, tokenIssued.AccessToken);
        Assert.Null(tokenIssued.RefreshToken);
        _refreshTokenService.Verify(s => s.Rotates(existingRefreshToken, request.ClientInfo), Times.Once);
        _refreshTokenService.VerifyNoOtherCalls();
        _grantIdGenerator.Verify(g => g.GenerateGrantId(), Times.Never);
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
            .Setup(e => e.EvaluateAuthorizationContext(request))
            .Returns(authContext);
        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(authSession, authContext, request.ClientInfo, ExistingGrantId, null))
            .ReturnsAsync(CreateAccessToken());
        _refreshTokenService
            .Setup(s => s.CreateRefreshTokenAsync(
                authSession, authContext, request.ClientInfo, existingRefreshToken, ExistingGrantId))
            .ReturnsAsync(CreateRefreshToken());
        _refreshTokenService
            .Setup(s => s.TrySpendAsync(existingRefreshToken, request.ClientInfo))
            .ReturnsAsync(false);

        var result = await _processor.ProcessAsync(request);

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
            .Setup(e => e.EvaluateAuthorizationContext(request))
            .Returns(authContext);
        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(authSession, authContext, request.ClientInfo, ExistingGrantId, null))
            .ReturnsAsync(accessToken);
        _refreshTokenService
            .Setup(s => s.CreateRefreshTokenAsync(
                authSession, authContext, request.ClientInfo, existingRefreshToken, ExistingGrantId))
            .ReturnsAsync(CreateRefreshToken());
        _identityTokenService
            .Setup(s => s.CreateIdentityTokenAsync(It.IsAny<AuthSession>(), authContext, request.ClientInfo, false, null, accessToken.EncodedJwt, null))
            .ThrowsAsync(new HttpRequestException("The client key set could not be fetched."));

        await Assert.ThrowsAsync<HttpRequestException>(() => _processor.ProcessAsync(request));

        _refreshTokenService.Verify(
            s => s.TrySpendAsync(It.IsAny<Jwt.JsonWebToken>(), It.IsAny<ClientInfo>()), Times.Never);
    }

    // The presented token stays unspent, so a response handing out nothing leaves the client a usable one. The refresh
    // token service is not called at all, as one without TrySpendAsync spends while it issues.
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

        _contextEvaluator
            .Setup(e => e.EvaluateAuthorizationContext(request))
            .Returns(authContext);
        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(authSession, authContext, request.ClientInfo, ExistingGrantId, null))
            .ReturnsAsync(accessToken);
        _identityTokenService
            .Setup(s => s.CreateIdentityTokenAsync(It.IsAny<AuthSession>(), authContext, request.ClientInfo, false, null, accessToken.EncodedJwt, null))
            .ThrowsAsync(new ClientJwtRefusedException(
                new ClientJwtRefusal(ClientJwtRefusalCause.NoClientEncryptionKey, "no key to encrypt to")));

        var result = await _processor.ProcessAsync(request);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.UnauthorizedClient, error.Error);
        _refreshTokenService.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task ProcessAsync_Renewal_IssuesOneIdentityTokenBeforeTheRefreshToken()
    {
        var scopes = new[] { Scopes.OpenId, Scopes.OfflineAccess };
        var existingRefreshToken = new Jwt.JsonWebToken { Payload = { GrantId = ExistingGrantId } };
        var authContext = new AuthorizationContext(TestConstants.DefaultClientId, scopes, null);
        var request = new ValidTokenRequest(
            CreateTokenRequest(),
            new RefreshTokenAuthorizedGrant(CreateAuthSession(), authContext, existingRefreshToken),
            RefreshingClient(),
            [],
            []);
        var issued = new List<string>();

        _contextEvaluator
            .Setup(e => e.EvaluateAuthorizationContext(request))
            .Returns(authContext);
        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(
                It.IsAny<AuthSession>(), authContext, request.ClientInfo, ExistingGrantId, null))
            .ReturnsAsync(CreateAccessToken());
        _identityTokenService
            .Setup(s => s.CreateIdentityTokenAsync(
                It.IsAny<AuthSession>(), authContext, request.ClientInfo, false, null, It.IsAny<string>(), null))
            .Callback(() => issued.Add("id_token"))
            .ReturnsAsync(CreateIdToken());
        _refreshTokenService
            .Setup(s => s.CreateRefreshTokenAsync(
                It.IsAny<AuthSession>(), authContext, request.ClientInfo, existingRefreshToken, ExistingGrantId))
            .Callback(() => issued.Add("refresh_token"))
            .ReturnsAsync(CreateRefreshToken());
        _refreshTokenService
            .Setup(s => s.TrySpendAsync(existingRefreshToken, request.ClientInfo))
            .ReturnsAsync(true);

        var result = await _processor.ProcessAsync(request);

        Assert.True(result.TryGetSuccess(out _));
        Assert.Equal(["id_token", "refresh_token"], issued);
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
            .Setup(e => e.EvaluateAuthorizationContext(request))
            .Returns(authContext);
        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(authSession, authContext, request.ClientInfo, ExistingGrantId, null))
            .ReturnsAsync(CreateAccessToken());
        _refreshTokenService
            .Setup(s => s.CreateRefreshTokenAsync(
                authSession, authContext, request.ClientInfo, existingRefreshToken, ExistingGrantId))
            .ReturnsAsync((EncodedJsonWebToken?)null);
        _refreshTokenService.Setup(s => s.Rotates(existingRefreshToken, request.ClientInfo)).Returns(false);

        var result = await _processor.ProcessAsync(request);

        Assert.True(result.TryGetSuccess(out var issued));
        Assert.Null(issued.RefreshToken);
        _refreshTokenService.Verify(
            s => s.TrySpendAsync(It.IsAny<Jwt.JsonWebToken>(), It.IsAny<ClientInfo>()), Times.Never);
    }

    // RFC 6749 section 5.2: an authorization whose only scope the client may not have is a refused scope, not a token
    // with none.
    [Theory]
    [InlineData(GrantTypes.AuthorizationCode)]
    [InlineData(GrantTypes.DeviceAuthorization)]
    [InlineData(GrantTypes.Ciba)]
    public async Task ProcessAsync_AuthorizedScopeLeftEmpty_ReturnsInvalidScope(string grantType)
    {
        var request = new ValidTokenRequest(
            new TokenRequest { GrantType = grantType },
            CreateAuthorizedGrant([Scopes.OfflineAccess]),
            new ClientInfo(TestConstants.DefaultClientId) { AllowedGrantTypes = CodeAndRefreshGrants },
            [],
            []);
        _contextEvaluator
            .Setup(e => e.EvaluateAuthorizationContext(request))
            .Returns(request.AuthorizedGrant.Context);

        var result = await _processor.ProcessAsync(request);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidScope, error.Error);
    }

    // A refresh token no grant of the client redeems is not issued, and the access token claims no offline access.
    [Fact]
    public async Task ProcessAsync_OfflineAccessForAClientThatRedeemsNoRefreshToken_IsIgnored()
    {
        var request = new ValidTokenRequest(
            CreateTokenRequest(),
            CreateAuthorizedGrant([TestConstants.EmailScope, Scopes.OfflineAccess]),
            new ClientInfo(TestConstants.DefaultClientId) { OfflineAccessAllowed = true },
            [],
            []);
        _contextEvaluator
            .Setup(e => e.EvaluateAuthorizationContext(request))
            .Returns(request.AuthorizedGrant.Context);
        AuthorizationContext? issuedFor = null;
        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(
                It.IsAny<AuthSession>(), It.IsAny<AuthorizationContext>(), request.ClientInfo, null, null))
            .Callback<AuthSession, AuthorizationContext, ClientInfo, string?, DateTimeOffset?>((_, context, _, _, _) => issuedFor = context)
            .ReturnsAsync(CreateAccessToken());

        var result = await _processor.ProcessAsync(request);

        Assert.True(result.TryGetSuccess(out var tokenIssued));
        Assert.Null(tokenIssued.RefreshToken);
        Assert.Equal([TestConstants.EmailScope], issuedFor!.Scope);
    }
}
