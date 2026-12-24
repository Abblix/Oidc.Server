// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Linq;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Token.Grants;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Tokens;
using Abblix.Oidc.Server.Features.Tokens.Validation;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Token;

/// <summary>
/// Unit tests for <see cref="RefreshTokenGrantHandler"/> verifying the refresh_token grant type
/// as defined in RFC 6749 section 6.
/// Tests cover token validation, client ownership verification, token type checking, and error conditions.
/// </summary>
public class RefreshTokenGrantHandlerTests
{
    private const string ClientId = "test_client_123";
    private const string DifferentClientId = "different_client_456";
    private const string ValidRefreshToken = "valid.refresh.token";

    private readonly Mock<IAuthServiceJwtValidator> _jwtValidator;
    private readonly Mock<IRefreshTokenService> _refreshTokenService;
    private readonly RefreshTokenGrantHandler _handler;

    public RefreshTokenGrantHandlerTests()
    {
        _jwtValidator = HostJwtValidator.Create();
        _refreshTokenService = new Mock<IRefreshTokenService>(MockBehavior.Strict);

        _handler = new RefreshTokenGrantHandler(
            _jwtValidator.Object,
            _refreshTokenService.Object);
    }

    /// <summary>
    /// RFC 6749 §5.2: a token request without the required refresh_token parameter is the caller's
    /// protocol error and yields invalid_request - previously it threw and surfaced as HTTP 500.
    /// </summary>
    [Fact]
    public async Task AuthorizeAsync_MissingRefreshToken_ReturnsInvalidRequest()
    {
        var result = await _handler.AuthorizeAsync(new TokenRequest(), new ClientInfo(ClientId) { OfflineAccessAllowed = true }, TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
    }

    /// <summary>
    /// Verifies that a valid refresh token from the correct client successfully issues a new access token.
    /// This is the standard refresh token flow.
    /// </summary>
    [Fact]
    public async Task ValidRefreshToken_ShouldReturnNewGrant()
    {
        // Arrange
        var clientInfo = new ClientInfo(ClientId) { OfflineAccessAllowed = true };
        var tokenRequest = new TokenRequest { RefreshToken = ValidRefreshToken };
        var refreshToken = CreateValidRefreshToken(ClientId);

        _jwtValidator
            .Setup(v => v.ValidateAsync(ValidRefreshToken, ServiceTokenValidation.AnyAudience))
            .ReturnsAsync(refreshToken);

        var expectedGrant = new AuthorizedGrant(
            new AuthSession("user123", "session1", DateTimeOffset.UtcNow, "192.168.1.1"),
            Context: new AuthorizationContext(ClientId, [Scopes.OpenId], null));

        _refreshTokenService
            .Setup(s => s.AuthorizeByRefreshTokenAsync(refreshToken, It.IsAny<ClientInfo>()))
            .ReturnsAsync(expectedGrant);

        // Act
        var result = await _handler.AuthorizeAsync(tokenRequest, clientInfo, TestContext.Current.CancellationToken);

        // Assert
        Assert.True(result.TryGetSuccess(out var grant));
        Assert.NotNull(grant);
        Assert.Equal(ClientId, grant.Context.ClientId);
    }

    /// <summary>
    /// Verifies that when the refresh token belongs to a different client, the request is rejected.
    /// This prevents token theft attacks where one client tries to use another client's refresh token.
    /// </summary>
    [Fact]
    public async Task RefreshToken_BelongsToDifferentClient_ShouldReturnError()
    {
        // Arrange
        var clientInfo = new ClientInfo(ClientId) { OfflineAccessAllowed = true };
        var tokenRequest = new TokenRequest { RefreshToken = ValidRefreshToken };
        var refreshToken = CreateValidRefreshToken(ClientId);

        _jwtValidator
            .Setup(v => v.ValidateAsync(ValidRefreshToken, ServiceTokenValidation.AnyAudience))
            .ReturnsAsync(refreshToken);

        // Token belongs to different client
        var grantForDifferentClient = new AuthorizedGrant(
            new AuthSession("user123", "session1", DateTimeOffset.UtcNow, "192.168.1.1"),
            Context: new AuthorizationContext(DifferentClientId, [Scopes.OpenId], null));

        _refreshTokenService
            .Setup(s => s.AuthorizeByRefreshTokenAsync(refreshToken, It.IsAny<ClientInfo>()))
            .ReturnsAsync(grantForDifferentClient);

        // Act
        var result = await _handler.AuthorizeAsync(tokenRequest, clientInfo, TestContext.Current.CancellationToken);

        // Assert
        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidGrant, error.Error);
        Assert.Contains("another client", error.ErrorDescription);
    }

    // RFC 6749 section 6: refused before the records are read, since reading a superseded token revokes the
    // grant of the client it was issued to.
    [Fact]
    public async Task RefreshToken_BelongsToDifferentClient_IsRefused_BeforeItsRecordsAreRead()
    {
        var handler = CreateReadingHandler(CreateValidRefreshToken(DifferentClientId), out var reader);

        var result = await handler.AuthorizeAsync(
            new TokenRequest { RefreshToken = ValidRefreshToken },
            new ClientInfo(ClientId),
            TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidGrant, error.Error);
        reader.Verify(
            v => v.ReadRecordsAsync(It.IsAny<JsonWebToken>(), It.IsAny<ValidationOptions>()), Times.Never);
    }

    [Fact]
    public async Task RefreshToken_RefusedByItsRecords_IsAnInvalidGrant()
    {
        var refreshToken = CreateValidRefreshToken(ClientId);
        var handler = CreateReadingHandler(refreshToken, out var reader);
        reader
            .Setup(v => v.ReadRecordsAsync(refreshToken, ServiceTokenValidation.AnyAudience))
            .ReturnsAsync(new JwtValidationError(JwtError.TokenAlreadyUsed, "Token was already used"));

        var result = await handler.AuthorizeAsync(
            new TokenRequest { RefreshToken = ValidRefreshToken },
            new ClientInfo(ClientId),
            TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidGrant, error.Error);
    }

    private RefreshTokenGrantHandler CreateReadingHandler(
        JsonWebToken refreshToken, out Mock<IAuthServiceJwtReader> reader)
    {
        var jwtValidator = HostJwtValidator.Reading(out reader);
        reader
            .Setup(v => v.ReadAuthenticAsync(
                ValidRefreshToken, It.IsAny<TokenTypePolicy>(), ServiceTokenValidation.AnyAudience))
            .ReturnsAsync(refreshToken);
        return new RefreshTokenGrantHandler(jwtValidator, _refreshTokenService.Object);
    }

    // RFC 7515 section 4.1.9: the short and the long form of a media type name one type.
    [Fact]
    public async Task RefreshToken_TypedInTheLongForm_IsTaken()
    {
        var refreshToken = CreateValidRefreshToken(ClientId);
        refreshToken.Header.Type = "application/" + JwtTypes.RefreshToken;
        _jwtValidator
            .Setup(v => v.ValidateAsync(ValidRefreshToken, ServiceTokenValidation.AnyAudience))
            .ReturnsAsync(refreshToken);
        _refreshTokenService
            .Setup(s => s.AuthorizeByRefreshTokenAsync(refreshToken, It.IsAny<ClientInfo>()))
            .ReturnsAsync(new AuthorizedGrant(
                new AuthSession("user123", "session1", DateTimeOffset.UtcNow, "192.168.1.1"),
                Context: new AuthorizationContext(ClientId, [Scopes.OpenId], null)));

        var result = await _handler.AuthorizeAsync(
            new TokenRequest { RefreshToken = ValidRefreshToken },
            new ClientInfo(ClientId) { OfflineAccessAllowed = true },
            TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out _));
    }

    /// <summary>
    /// Verifies that when an access token is provided instead of a refresh token, the request is rejected.
    /// The handler must validate that the token type is specifically 'refresh_token'.
    /// </summary>
    [Fact]
    public async Task WrongTokenType_AccessToken_ShouldReturnError()
    {
        // Arrange
        var clientInfo = new ClientInfo(ClientId) { OfflineAccessAllowed = true };
        var tokenRequest = new TokenRequest { RefreshToken = ValidRefreshToken };
        var accessToken = CreateTokenWithType(JsonWebTokenTypes.AccessToken);

        _jwtValidator
            .Setup(v => v.ValidateAsync(ValidRefreshToken, ServiceTokenValidation.AnyAudience))
            .ReturnsAsync(accessToken);

        // Act
        var result = await _handler.AuthorizeAsync(tokenRequest, clientInfo, TestContext.Current.CancellationToken);

        // Assert
        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidGrant, error.Error);
    }

    /// <summary>
    /// Verifies that when an ID token is provided instead of a refresh token, the request is rejected.
    /// </summary>
    [Fact]
    public async Task WrongTokenType_IdToken_ShouldReturnError()
    {
        // Arrange
        var clientInfo = new ClientInfo(ClientId) { OfflineAccessAllowed = true };
        var tokenRequest = new TokenRequest { RefreshToken = ValidRefreshToken };
        var idToken = CreateTokenWithType("JWT");

        _jwtValidator
            .Setup(v => v.ValidateAsync(ValidRefreshToken, ServiceTokenValidation.AnyAudience))
            .ReturnsAsync(idToken);

        // Act
        var result = await _handler.AuthorizeAsync(tokenRequest, clientInfo, TestContext.Current.CancellationToken);

        // Assert
        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidGrant, error.Error);
    }

    /// <summary>
    /// Verifies that a malformed JWT results in an invalid_grant error.
    /// </summary>
    [Fact]
    public async Task MalformedJwt_ShouldReturnError()
    {
        // Arrange
        var clientInfo = new ClientInfo(ClientId) { OfflineAccessAllowed = true };
        var tokenRequest = new TokenRequest { RefreshToken = "malformed.jwt" };

        _jwtValidator
            .Setup(v => v.ValidateAsync("malformed.jwt", ServiceTokenValidation.AnyAudience))
            .ReturnsAsync(new JwtValidationError(JwtError.InvalidToken, "Token is malformed"));

        // Act
        var result = await _handler.AuthorizeAsync(tokenRequest, clientInfo, TestContext.Current.CancellationToken);

        // Assert
        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidGrant, error.Error);
        Assert.Contains("Token is malformed", error.ErrorDescription);
    }

    /// <summary>
    /// Verifies that an expired refresh token results in an invalid_grant error.
    /// </summary>
    [Fact]
    public async Task ExpiredRefreshToken_ShouldReturnError()
    {
        // Arrange
        var clientInfo = new ClientInfo(ClientId) { OfflineAccessAllowed = true };
        var tokenRequest = new TokenRequest { RefreshToken = ValidRefreshToken };

        _jwtValidator
            .Setup(v => v.ValidateAsync(ValidRefreshToken, ServiceTokenValidation.AnyAudience))
            .ReturnsAsync(new JwtValidationError(JwtError.InvalidToken, "Token has expired"));

        // Act
        var result = await _handler.AuthorizeAsync(tokenRequest, clientInfo, TestContext.Current.CancellationToken);

        // Assert
        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidGrant, error.Error);
        Assert.Contains("Token has expired", error.ErrorDescription);
    }

    /// <summary>
    /// Verifies that when the refresh token service returns an error (e.g., token revoked),
    /// the error is properly propagated.
    /// </summary>
    [Fact]
    public async Task RefreshTokenService_ReturnsError_ShouldPropagateError()
    {
        // Arrange
        var clientInfo = new ClientInfo(ClientId) { OfflineAccessAllowed = true };
        var tokenRequest = new TokenRequest { RefreshToken = ValidRefreshToken };
        var refreshToken = CreateValidRefreshToken(ClientId);

        _jwtValidator
            .Setup(v => v.ValidateAsync(ValidRefreshToken, ServiceTokenValidation.AnyAudience))
            .ReturnsAsync(refreshToken);

        var serviceError = new OidcError(ErrorCodes.InvalidGrant, "Token has been revoked");
        _refreshTokenService
            .Setup(s => s.AuthorizeByRefreshTokenAsync(refreshToken, It.IsAny<ClientInfo>()))
            .ReturnsAsync(serviceError);

        // Act
        var result = await _handler.AuthorizeAsync(tokenRequest, clientInfo, TestContext.Current.CancellationToken);

        // Assert
        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidGrant, error.Error);
        Assert.Contains("Token has been revoked", error.ErrorDescription);
    }

    /// <summary>
    /// Verifies that the handler reports the correct supported grant type.
    /// </summary>
    [Fact]
    public void GrantTypesSupported_ShouldReturnRefreshToken()
    {
        // Act
        var grantTypes = _handler.GrantTypesSupported.ToArray();

        // Assert
        Assert.Single(grantTypes);
        Assert.Equal(GrantTypes.RefreshToken, grantTypes[0]);
    }

    /// <summary>
    /// Creates a valid refresh token JWT with the specified client ID.
    /// </summary>
    private static JsonWebToken CreateValidRefreshToken(string clientId)
    {
        return new JsonWebToken
        {
            Header = { Type = JwtTypes.RefreshToken, Algorithm = SigningAlgorithms.RS256 },
            Payload =
            {
                JwtId = Guid.NewGuid().ToString("N"),
                Issuer = "https://issuer.example.com",
                Subject = "user123",
                ClientId = clientId,
                Audiences = ["test-audience"],
                IssuedAt = DateTimeOffset.UtcNow,
                ExpiresAt = DateTimeOffset.UtcNow.AddDays(30),
            },
        };
    }

    /// <summary>
    /// Creates a JWT with a specific token type.
    /// </summary>
    private static JsonWebToken CreateTokenWithType(string tokenType)
    {
        return new JsonWebToken
        {
            Header = { Type = tokenType, Algorithm = SigningAlgorithms.RS256 },
            Payload =
            {
                JwtId = Guid.NewGuid().ToString("N"),
                Issuer = "https://issuer.example.com",
                Subject = "user123",
                Audiences = ["test-audience"],
                IssuedAt = DateTimeOffset.UtcNow,
                ExpiresAt = DateTimeOffset.UtcNow.AddHours(1),
            },
        };
    }
}
