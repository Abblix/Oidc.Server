// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using System;
using System.Linq;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Token.Grants;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.Tokens;
using Abblix.Oidc.Server.Features.Tokens.Validation;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Model;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Token;

public class RefreshTokenGrantHandlerTests
{
    private const string ClientId = "test_client_123";
    private const string DifferentClientId = "different_client_456";
    private const string ValidRefreshToken = "valid.refresh.token";

    private readonly Mock<IAuthServiceJwtReader> _jwtValidator;
    private readonly Mock<IRefreshTokenService> _refreshTokenService;
    private readonly RefreshTokenGrantHandler _handler;

    public RefreshTokenGrantHandlerTests()
    {
        _jwtValidator = new Mock<IAuthServiceJwtReader>(MockBehavior.Strict);
        _refreshTokenService = new Mock<IRefreshTokenService>(MockBehavior.Strict);

        _handler = new RefreshTokenGrantHandler(
            _jwtValidator.Object,
            _refreshTokenService.Object);
    }

    // RFC 6749 section 5.2: a token request without the required refresh_token parameter is invalid_request.
    [Fact]
    public async Task AuthorizeAsync_MissingRefreshToken_ReturnsInvalidRequest()
    {
        var result = await _handler.AuthorizeAsync(SingleIssuer.Tenant, new TokenRequest(), new ClientInfo(ClientId), Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
    }

    [Fact]
    public async Task ValidRefreshToken_ShouldReturnNewGrant()
    {
        var clientInfo = new ClientInfo(ClientId) { OfflineAccess = OfflineAccess.ConsentRequired };
        var tokenRequest = new TokenRequest { RefreshToken = ValidRefreshToken };
        var refreshToken = CreateValidRefreshToken(ClientId);

        _jwtValidator
            .Setup(v => v.ReadAuthenticAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), ValidRefreshToken, It.IsAny<TokenTypePolicy>(), ServiceTokenValidation.AnyAudience))
            .ReturnsAsync(refreshToken);
        _jwtValidator
            .Setup(v => v.ReadRecordsAsync(TestTenant.Matched, It.IsAny<IClientInfoProvider>(), refreshToken, ServiceTokenValidation.AnyAudience))
            .ReturnsAsync(refreshToken);

        var expectedGrant = new AuthorizedGrant(
            new AuthSession("user123", "session1", TimeProvider.System.GetUtcNow(), "192.168.1.1"),
            Context: new AuthorizationContext(ClientId, [Scopes.OpenId], null));

        _refreshTokenService
            .Setup(s => s.AuthorizeByRefreshTokenAsync(TestTenant.Matched, refreshToken, It.IsAny<ClientInfo>()))
            .ReturnsAsync(expectedGrant);

        var result = await _handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.NotNull(grant);
        Assert.Equal(ClientId, grant.Context.ClientId);
        _jwtValidator.Verify(v => v.ReadAuthenticAsync(
            TestTenant.Matched, clientInfo, It.IsAny<IClientInfoProvider>(), ValidRefreshToken, It.IsAny<TokenTypePolicy>(),
            ServiceTokenValidation.AnyAudience));
    }

    // A refresh token exists only for offline access, so a client not allowed it is refused.
    [Fact]
    public async Task RefreshToken_FromClientNotAllowedOfflineAccess_IsRefused()
    {
        var clientInfo = new ClientInfo(ClientId) { OfflineAccess = OfflineAccess.Disabled };
        var tokenRequest = new TokenRequest { RefreshToken = ValidRefreshToken };
        var refreshToken = CreateValidRefreshToken(ClientId);
        _jwtValidator
            .Setup(v => v.ReadAuthenticAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), ValidRefreshToken, It.IsAny<TokenTypePolicy>(), ServiceTokenValidation.AnyAudience))
            .ReturnsAsync(refreshToken);
        _jwtValidator
            .Setup(v => v.ReadRecordsAsync(TestTenant.Matched, It.IsAny<IClientInfoProvider>(), refreshToken, ServiceTokenValidation.AnyAudience))
            .ReturnsAsync(refreshToken);
        _refreshTokenService
            .Setup(s => s.AuthorizeByRefreshTokenAsync(TestTenant.Matched, refreshToken, It.IsAny<ClientInfo>()))
            .ReturnsAsync(new AuthorizedGrant(
                new AuthSession("user123", "session1", TimeProvider.System.GetUtcNow(), "192.168.1.1"),
                Context: new AuthorizationContext(ClientId, [Scopes.OpenId, Scopes.OfflineAccess], null)));

        var result = await _handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidGrant, error.Error);
    }

    // RFC 6749 section 6: refused before the records are read, since reading a superseded token revokes the
    // grant of the client it was issued to.
    [Fact]
    public async Task RefreshToken_BelongsToDifferentClient_IsRefused_BeforeItsRecordsAreRead()
    {
        var clientInfo = new ClientInfo(ClientId);
        var tokenRequest = new TokenRequest { RefreshToken = ValidRefreshToken };
        var refreshToken = CreateValidRefreshToken(DifferentClientId);

        _jwtValidator
            .Setup(v => v.ReadAuthenticAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), ValidRefreshToken, It.IsAny<TokenTypePolicy>(), ServiceTokenValidation.AnyAudience))
            .ReturnsAsync(refreshToken);

        var result = await _handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidGrant, error.Error);
        _jwtValidator.Verify(
            v => v.ReadRecordsAsync(It.IsAny<TenantDefinition>(), It.IsAny<IClientInfoProvider>(), It.IsAny<JsonWebToken>(), It.IsAny<ValidationOptions>()),
            Times.Never);
    }

    [Fact]
    public async Task RefreshToken_RefusedByItsRecords_IsAnInvalidGrant()
    {
        var clientInfo = new ClientInfo(ClientId);
        var tokenRequest = new TokenRequest { RefreshToken = ValidRefreshToken };
        var refreshToken = CreateValidRefreshToken(ClientId);

        _jwtValidator
            .Setup(v => v.ReadAuthenticAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), ValidRefreshToken, It.IsAny<TokenTypePolicy>(), ServiceTokenValidation.AnyAudience))
            .ReturnsAsync(refreshToken);
        _jwtValidator
            .Setup(v => v.ReadRecordsAsync(TestTenant.Matched, It.IsAny<IClientInfoProvider>(), refreshToken, ServiceTokenValidation.AnyAudience))
            .ReturnsAsync(new JwtValidationError(JwtError.TokenAlreadyUsed, "Token was already used"));

        var result = await _handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidGrant, error.Error);
    }

    [Fact]
    public async Task TokenOfAnotherType_ShouldReturnError()
    {
        var clientInfo = new ClientInfo(ClientId);
        var tokenRequest = new TokenRequest { RefreshToken = ValidRefreshToken };

        _jwtValidator
            .Setup(v => v.ReadAuthenticAsync(
                TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), ValidRefreshToken,
                TokenTypesArg.Is(TokenTypePolicy.Exactly(JwtTypes.RefreshToken)),
                ServiceTokenValidation.AnyAudience))
            .ReturnsAsync(new JwtValidationError(JwtError.InvalidTokenType, "an access token"));

        var result = await _handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidGrant, error.Error);
    }

    [Fact]
    public async Task MalformedJwt_ShouldReturnError()
    {
        var clientInfo = new ClientInfo(ClientId);
        var tokenRequest = new TokenRequest { RefreshToken = "malformed.jwt" };

        _jwtValidator
            .Setup(v => v.ReadAuthenticAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), "malformed.jwt", It.IsAny<TokenTypePolicy>(), ServiceTokenValidation.AnyAudience))
            .ReturnsAsync(new JwtValidationError(JwtError.InvalidToken, "Token is malformed"));

        var result = await _handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidGrant, error.Error);
        Assert.Contains("Token is malformed", error.ErrorDescription);
    }

    [Fact]
    public async Task ExpiredRefreshToken_ShouldReturnError()
    {
        var clientInfo = new ClientInfo(ClientId);
        var tokenRequest = new TokenRequest { RefreshToken = ValidRefreshToken };

        _jwtValidator
            .Setup(v => v.ReadAuthenticAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), ValidRefreshToken, It.IsAny<TokenTypePolicy>(), ServiceTokenValidation.AnyAudience))
            .ReturnsAsync(new JwtValidationError(JwtError.InvalidToken, "Token has expired"));

        var result = await _handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidGrant, error.Error);
        Assert.Contains("Token has expired", error.ErrorDescription);
    }

    [Fact]
    public async Task RefreshTokenService_ReturnsError_ShouldPropagateError()
    {
        var clientInfo = new ClientInfo(ClientId);
        var tokenRequest = new TokenRequest { RefreshToken = ValidRefreshToken };
        var refreshToken = CreateValidRefreshToken(ClientId);

        _jwtValidator
            .Setup(v => v.ReadAuthenticAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), ValidRefreshToken, It.IsAny<TokenTypePolicy>(), ServiceTokenValidation.AnyAudience))
            .ReturnsAsync(refreshToken);
        _jwtValidator
            .Setup(v => v.ReadRecordsAsync(TestTenant.Matched, It.IsAny<IClientInfoProvider>(), refreshToken, ServiceTokenValidation.AnyAudience))
            .ReturnsAsync(refreshToken);

        var serviceError = new OidcError(ErrorCodes.InvalidGrant, "Token has been revoked");
        _refreshTokenService
            .Setup(s => s.AuthorizeByRefreshTokenAsync(TestTenant.Matched, refreshToken, It.IsAny<ClientInfo>()))
            .ReturnsAsync(serviceError);

        var result = await _handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidGrant, error.Error);
        Assert.Contains("Token has been revoked", error.ErrorDescription);
    }

    [Fact]
    public void GrantTypesSupported_ShouldReturnRefreshToken()
    {
        var grantTypes = _handler.GrantTypesSupported.ToArray();

        Assert.Single(grantTypes);
        Assert.Equal(GrantTypes.RefreshToken, grantTypes[0]);
    }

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
                IssuedAt = TimeProvider.System.GetUtcNow(),
                ExpiresAt = TimeProvider.System.GetUtcNow().AddDays(30),
            },
        };
    }
}
