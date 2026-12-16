// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Buffers.Text;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.Tokens;
using Abblix.Oidc.Server.Features.Tokens.Formatters;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Features.UserInfo;
using Abblix.Oidc.Server.Model;
using Microsoft.Extensions.Time.Testing;
using Moq;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.Tokens;

public class IdentityTokenServiceTests
{
    private static readonly string Issuer = TestConstants.DefaultIssuer.OriginalString;
    private const string ClientId = "test_client_123";
    private const string UserId = "user_456";
    private const string SessionId = "session_789";
    private const string EncodedToken = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyXzQ1NiJ9.signature";
    private const string AuthCode = "auth_code_abc123";
    private const string AccessToken = "access_token_xyz789";

    private readonly Mock<IClientJwtFormatter> _jwtFormatter;
    private readonly Mock<IUserClaimsProvider> _userClaimsProvider;
    private readonly IdentityTokenService _service;
    private readonly DateTimeOffset _currentTime = new(2024, 1, 15, 12, 0, 0, TimeSpan.Zero);

    public IdentityTokenServiceTests()
    {
        var timeProvider = new FakeTimeProvider(_currentTime);

        _jwtFormatter = new Mock<IClientJwtFormatter>(MockBehavior.Strict);
        _userClaimsProvider = new Mock<IUserClaimsProvider>(MockBehavior.Strict);

        _service = new IdentityTokenService(
            SingleIssuer.LicensedCatalog,
            timeProvider,
            _jwtFormatter.Object,
            _userClaimsProvider.Object);
    }

    [Fact]
    public async Task CreateIdentityToken_ShouldSetCorrectAlgorithm()
    {
        var authSession = CreateAuthSession();
        var authContext = CreateAuthorizationContext();
        var clientInfo = CreateClientInfo();
        var userClaims = CreateUserClaims();

        _userClaimsProvider
            .Setup(p => p.GetUserClaimsAsync(TestTenant.Matched, authSession, authContext.Scope, null, clientInfo))
            .ReturnsAsync(userClaims);

        JsonWebToken? capturedToken = null;
        _jwtFormatter
            .Setup(f => f.FormatAsync(TestTenant.Matched, It.IsAny<JsonWebToken>(), clientInfo, It.IsAny<ClientJwtEncryption>()))
            .Callback<TenantDefinition, JsonWebToken, ClientInfo, ClientJwtEncryption>((_, jwt, _, _) => capturedToken = jwt)
            .ReturnsAsync(EncodedToken);

        await _service.CreateIdentityTokenAsync(SingleIssuer.Tenant, new IdentityTokenRequest(authSession, authContext, clientInfo, true, null, null, null));

        Assert.NotNull(capturedToken);
        Assert.Equal(SigningAlgorithms.RS256, capturedToken.Header.Algorithm);
    }

    // CIBA Core 1.0 section 10.3.1 worked example: the auth_req_id goes in verbatim, and the hash is the
    // specification's printed value rather than one recomputed here.
    [Fact]
    public async Task CreateIdentityToken_ForAPushDelivery_BindsTheRequestAndTheRefreshToken()
    {
        var authSession = CreateAuthSession();
        var authContext = CreateAuthorizationContext();
        var clientInfo = CreateClientInfo();

        _userClaimsProvider
            .Setup(p => p.GetUserClaimsAsync(TestTenant.Matched, authSession, authContext.Scope, null, clientInfo))
            .ReturnsAsync(CreateUserClaims());

        JsonWebToken? capturedToken = null;
        _jwtFormatter
            .Setup(f => f.FormatAsync(TestTenant.Matched, It.IsAny<JsonWebToken>(), clientInfo, It.IsAny<ClientJwtEncryption>()))
            .Callback<TenantDefinition, JsonWebToken, ClientInfo, ClientJwtEncryption>((_, jwt, _, _) => capturedToken = jwt)
            .ReturnsAsync(EncodedToken);

        const string authenticationRequestId = "1c266114-a1be-4252-8ad1-04986c5b9ac1";
        const string refreshToken = "4bwc0ESC_IAhflf-ACC_vjD_ltc11ne-8gFPfA2Kx16";
        const string refreshTokenHash = "sHahCuSpXCRg5mkDDvvr4w";

        await _service.CreateIdentityTokenAsync(SingleIssuer.Tenant, new IdentityTokenRequest(authSession, authContext, clientInfo, true, null, null, null, new PushDeliveryBindings(authenticationRequestId, refreshToken)));

        Assert.NotNull(capturedToken);

        Assert.Equal(
            authenticationRequestId,
            capturedToken.Payload[OidcClaimTypes.AuthenticationRequestId]!.GetValue<string>());

        Assert.Equal(
            refreshTokenHash,
            capturedToken.Payload[OidcClaimTypes.RefreshTokenHash]!.GetValue<string>());
    }

    [Fact]
    public async Task CreateIdentityToken_ForAPushDeliveryWithoutARefreshToken_OmitsOnlyThatHash()
    {
        var authSession = CreateAuthSession();
        var authContext = CreateAuthorizationContext();
        var clientInfo = CreateClientInfo();

        _userClaimsProvider
            .Setup(p => p.GetUserClaimsAsync(TestTenant.Matched, authSession, authContext.Scope, null, clientInfo))
            .ReturnsAsync(CreateUserClaims());

        JsonWebToken? capturedToken = null;
        _jwtFormatter
            .Setup(f => f.FormatAsync(TestTenant.Matched, It.IsAny<JsonWebToken>(), clientInfo, It.IsAny<ClientJwtEncryption>()))
            .Callback<TenantDefinition, JsonWebToken, ClientInfo, ClientJwtEncryption>((_, jwt, _, _) => capturedToken = jwt)
            .ReturnsAsync(EncodedToken);

        await _service.CreateIdentityTokenAsync(SingleIssuer.Tenant, new IdentityTokenRequest(authSession, authContext, clientInfo, true, null, null, null, new PushDeliveryBindings("some-request", RefreshToken: null)));

        Assert.NotNull(capturedToken);
        Assert.NotNull(capturedToken.Payload[OidcClaimTypes.AuthenticationRequestId]);
        Assert.Null(capturedToken.Payload[OidcClaimTypes.RefreshTokenHash]);
    }

    [Fact]
    public async Task CreateIdentityToken_WithoutAPushDelivery_CarriesNeitherBinding()
    {
        var authSession = CreateAuthSession();
        var authContext = CreateAuthorizationContext();
        var clientInfo = CreateClientInfo();

        _userClaimsProvider
            .Setup(p => p.GetUserClaimsAsync(TestTenant.Matched, authSession, authContext.Scope, null, clientInfo))
            .ReturnsAsync(CreateUserClaims());

        JsonWebToken? capturedToken = null;
        _jwtFormatter
            .Setup(f => f.FormatAsync(TestTenant.Matched, It.IsAny<JsonWebToken>(), clientInfo, It.IsAny<ClientJwtEncryption>()))
            .Callback<TenantDefinition, JsonWebToken, ClientInfo, ClientJwtEncryption>((_, jwt, _, _) => capturedToken = jwt)
            .ReturnsAsync(EncodedToken);

        await _service.CreateIdentityTokenAsync(SingleIssuer.Tenant, new IdentityTokenRequest(authSession, authContext, clientInfo, true, null, null, null));

        Assert.NotNull(capturedToken);
        Assert.Null(capturedToken.Payload[OidcClaimTypes.AuthenticationRequestId]);
        Assert.Null(capturedToken.Payload[OidcClaimTypes.RefreshTokenHash]);
    }

    [Fact]
    public async Task CreateIdentityToken_ShouldSetCorrectTimestampsAndIssuer()
    {
        var authSession = CreateAuthSession();
        var authContext = CreateAuthorizationContext();
        var clientInfo = CreateClientInfo(identityTokenExpiresIn: TimeSpan.FromMinutes(15));
        var userClaims = CreateUserClaims();

        _userClaimsProvider
            .Setup(p => p.GetUserClaimsAsync(TestTenant.Matched, authSession, authContext.Scope, null, clientInfo))
            .ReturnsAsync(userClaims);

        JsonWebToken? capturedToken = null;
        _jwtFormatter
            .Setup(f => f.FormatAsync(TestTenant.Matched, It.IsAny<JsonWebToken>(), clientInfo, It.IsAny<ClientJwtEncryption>()))
            .Callback<TenantDefinition, JsonWebToken, ClientInfo, ClientJwtEncryption>((_, jwt, _, _) => capturedToken = jwt)
            .ReturnsAsync(EncodedToken);

        await _service.CreateIdentityTokenAsync(SingleIssuer.Tenant, new IdentityTokenRequest(authSession, authContext, clientInfo, true, null, null, null));

        Assert.NotNull(capturedToken);
        Assert.Equal(_currentTime, capturedToken.Payload.IssuedAt);
        Assert.Equal(_currentTime, capturedToken.Payload.NotBefore);
        Assert.Equal(_currentTime.AddMinutes(15), capturedToken.Payload.ExpiresAt);
        Assert.Equal(Issuer, capturedToken.Payload.Issuer);
    }

    [Fact]
    public async Task CreateIdentityToken_ShouldIncludeSessionClaims()
    {
        var authTime = _currentTime.AddMinutes(-10);
        var authSession = new AuthSession(
            Subject: UserId,
            SessionId: SessionId,
            AuthenticationTime: authTime,
            IdentityProvider: "google")
        {
            AuthContextClassRef = "urn:oasis:names:tc:SAML:2.0:ac:classes:Password",
            AuthenticationMethodReferences = ["pwd", "mfa"]
        };

        var authContext = CreateAuthorizationContext();
        var clientInfo = CreateClientInfo();
        // sid is stated only to a client told the session at logout
        clientInfo.BackChannelLogout = new BackChannelLogoutOptions(new Uri("https://client.example.com/back-channel-logout"));
        var userClaims = CreateUserClaims();

        _userClaimsProvider
            .Setup(p => p.GetUserClaimsAsync(TestTenant.Matched, authSession, authContext.Scope, null, clientInfo))
            .ReturnsAsync(userClaims);

        JsonWebToken? capturedToken = null;
        _jwtFormatter
            .Setup(f => f.FormatAsync(TestTenant.Matched, It.IsAny<JsonWebToken>(), clientInfo, It.IsAny<ClientJwtEncryption>()))
            .Callback<TenantDefinition, JsonWebToken, ClientInfo, ClientJwtEncryption>((_, jwt, _, _) => capturedToken = jwt)
            .ReturnsAsync(EncodedToken);

        await _service.CreateIdentityTokenAsync(SingleIssuer.Tenant, new IdentityTokenRequest(authSession, authContext, clientInfo, true, null, null, null));

        Assert.NotNull(capturedToken);
        Assert.Equal(SessionId, capturedToken.Payload.SessionId);
        Assert.Equal(authTime, capturedToken.Payload.AuthenticationTime);
        Assert.Equal("urn:oasis:names:tc:SAML:2.0:ac:classes:Password", capturedToken.Payload.AuthContextClassRef);
        Assert.Equal(["pwd", "mfa"], capturedToken.Payload.AuthenticationMethodReferences);
    }

    [Fact]
    public async Task CreateIdentityToken_ShouldIncludeAudienceAndNonce()
    {
        var authSession = CreateAuthSession();
        var authContext = new AuthorizationContext(ClientId, [Scopes.OpenId], null)
        {
            Nonce = "nonce_xyz123"
        };
        var clientInfo = CreateClientInfo();
        var userClaims = CreateUserClaims();

        _userClaimsProvider
            .Setup(p => p.GetUserClaimsAsync(TestTenant.Matched, authSession, authContext.Scope, null, clientInfo))
            .ReturnsAsync(userClaims);

        JsonWebToken? capturedToken = null;
        _jwtFormatter
            .Setup(f => f.FormatAsync(TestTenant.Matched, It.IsAny<JsonWebToken>(), clientInfo, It.IsAny<ClientJwtEncryption>()))
            .Callback<TenantDefinition, JsonWebToken, ClientInfo, ClientJwtEncryption>((_, jwt, _, _) => capturedToken = jwt)
            .ReturnsAsync(EncodedToken);

        await _service.CreateIdentityTokenAsync(SingleIssuer.Tenant, new IdentityTokenRequest(authSession, authContext, clientInfo, true, null, null, null));

        Assert.NotNull(capturedToken);
        Assert.Equal([ClientId], capturedToken.Payload.Audiences);
        Assert.Equal("nonce_xyz123", capturedToken.Payload.Nonce);
    }

    [Fact]
    public async Task CreateIdentityToken_ShouldIncludeUserClaims()
    {
        var authSession = CreateAuthSession();
        var authContext = CreateAuthorizationContext();
        var clientInfo = CreateClientInfo();
        var userClaims = new JsonObject
        {
            ["sub"] = UserId,
            ["name"] = "John Doe",
            ["email"] = "john.doe@example.com",
            ["email_verified"] = true
        };

        _userClaimsProvider
            .Setup(p => p.GetUserClaimsAsync(TestTenant.Matched, authSession, authContext.Scope, null, clientInfo))
            .ReturnsAsync(userClaims);

        JsonWebToken? capturedToken = null;
        _jwtFormatter
            .Setup(f => f.FormatAsync(TestTenant.Matched, It.IsAny<JsonWebToken>(), clientInfo, It.IsAny<ClientJwtEncryption>()))
            .Callback<TenantDefinition, JsonWebToken, ClientInfo, ClientJwtEncryption>((_, jwt, _, _) => capturedToken = jwt)
            .ReturnsAsync(EncodedToken);

        await _service.CreateIdentityTokenAsync(SingleIssuer.Tenant, new IdentityTokenRequest(authSession, authContext, clientInfo, true, null, null, null));

        Assert.NotNull(capturedToken);
        Assert.Equal(UserId, capturedToken.Payload.Subject);
        Assert.Equal("John Doe", capturedToken.Payload["name"]?.GetValue<string>());
        Assert.Equal("john.doe@example.com", capturedToken.Payload["email"]?.GetValue<string>());
        Assert.True(capturedToken.Payload["email_verified"]?.GetValue<bool>());
    }

    [Fact]
    public async Task CreateIdentityToken_WhenUserClaimsNull_ShouldReturnNull()
    {
        var authSession = CreateAuthSession();
        var authContext = CreateAuthorizationContext();
        var clientInfo = CreateClientInfo();

        _userClaimsProvider
            .Setup(p => p.GetUserClaimsAsync(TestTenant.Matched, authSession, authContext.Scope, null, clientInfo))
            .ReturnsAsync((JsonObject?)null);

        var result = await _service.CreateIdentityTokenAsync(SingleIssuer.Tenant, new IdentityTokenRequest(authSession, authContext, clientInfo, true, null, null, null));

        Assert.Null(result);
    }

    [Fact]
    public async Task CreateIdentityToken_WhenNotIncludingUserClaims_ShouldFilterScopes()
    {
        var authSession = CreateAuthSession();
        var scopes = new[]
            { Scopes.OpenId, Scopes.Profile, Scopes.Email, Scopes.Address, Scopes.Phone, "custom_scope" };
        var authContext = new AuthorizationContext(ClientId, scopes, null);
        var clientInfo = CreateClientInfo();
        var userClaims = CreateUserClaims();

        var expectedScopes = new[] { Scopes.OpenId, "custom_scope" };

        _userClaimsProvider
            .Setup(p => p.GetUserClaimsAsync(
                TestTenant.Matched,
                authSession,
                It.Is<ICollection<string>>(s => s.SequenceEqual(expectedScopes)),
                null,
                clientInfo))
            .ReturnsAsync(userClaims);

        _jwtFormatter
            .Setup(f => f.FormatAsync(TestTenant.Matched, It.IsAny<JsonWebToken>(), clientInfo, It.IsAny<ClientJwtEncryption>()))
            .ReturnsAsync(EncodedToken);

        await _service.CreateIdentityTokenAsync(SingleIssuer.Tenant, new IdentityTokenRequest(authSession, authContext, clientInfo, false, null, null, null));

        _userClaimsProvider.Verify(
            p => p.GetUserClaimsAsync(
                TestTenant.Matched,
                authSession,
                It.Is<ICollection<string>>(s => s.SequenceEqual(expectedScopes)),
                null,
                clientInfo),
            Times.Once);
    }

    [Fact]
    public async Task CreateIdentityToken_WhenForceUserClaims_ShouldNotFilterScopes()
    {
        var authSession = CreateAuthSession();
        var scopes = new[] { Scopes.OpenId, Scopes.Profile, Scopes.Email, Scopes.Phone };
        var authContext = new AuthorizationContext(ClientId, scopes, null);
        var clientInfo = CreateClientInfo();
        clientInfo.ForceUserClaimsInIdentityToken = true;
        var userClaims = CreateUserClaims();

        _userClaimsProvider
            .Setup(p => p.GetUserClaimsAsync(
                TestTenant.Matched,
                authSession,
                It.Is<ICollection<string>>(s => s.SequenceEqual(scopes)),
                null,
                clientInfo))
            .ReturnsAsync(userClaims);

        _jwtFormatter
            .Setup(f => f.FormatAsync(TestTenant.Matched, It.IsAny<JsonWebToken>(), clientInfo, It.IsAny<ClientJwtEncryption>()))
            .ReturnsAsync(EncodedToken);

        await _service.CreateIdentityTokenAsync(SingleIssuer.Tenant, new IdentityTokenRequest(authSession, authContext, clientInfo, false, null, null, null));

        _userClaimsProvider.Verify(
            p => p.GetUserClaimsAsync(
                TestTenant.Matched,
                authSession,
                It.Is<ICollection<string>>(s => s.SequenceEqual(scopes)),
                null,
                clientInfo),
            Times.Once);
    }

    [Fact]
    public async Task CreateIdentityToken_WithAuthorizationCode_ShouldIncludeCodeHash()
    {
        var authSession = CreateAuthSession();
        var authContext = CreateAuthorizationContext();
        var clientInfo = CreateClientInfo();
        var userClaims = CreateUserClaims();

        _userClaimsProvider
            .Setup(p => p.GetUserClaimsAsync(TestTenant.Matched, authSession, authContext.Scope, null, clientInfo))
            .ReturnsAsync(userClaims);

        JsonWebToken? capturedToken = null;
        _jwtFormatter
            .Setup(f => f.FormatAsync(TestTenant.Matched, It.IsAny<JsonWebToken>(), clientInfo, It.IsAny<ClientJwtEncryption>()))
            .Callback<TenantDefinition, JsonWebToken, ClientInfo, ClientJwtEncryption>((_, jwt, _, _) => capturedToken = jwt)
            .ReturnsAsync(EncodedToken);

        await _service.CreateIdentityTokenAsync(SingleIssuer.Tenant, new IdentityTokenRequest(authSession, authContext, clientInfo, true, AuthCode, null, null));

        Assert.NotNull(capturedToken);
        var cHash = capturedToken.Payload[IanaClaimTypes.CHash];
        Assert.NotNull(cHash);
        Assert.IsType<string>(cHash?.GetValue<string>());
        Assert.NotEmpty(cHash.GetValue<string>());
    }

    [Fact]
    public async Task CreateIdentityToken_WithAccessToken_ShouldIncludeAccessTokenHash()
    {
        var authSession = CreateAuthSession();
        var authContext = CreateAuthorizationContext();
        var clientInfo = CreateClientInfo();
        var userClaims = CreateUserClaims();

        _userClaimsProvider
            .Setup(p => p.GetUserClaimsAsync(TestTenant.Matched, authSession, authContext.Scope, null, clientInfo))
            .ReturnsAsync(userClaims);

        JsonWebToken? capturedToken = null;
        _jwtFormatter
            .Setup(f => f.FormatAsync(TestTenant.Matched, It.IsAny<JsonWebToken>(), clientInfo, It.IsAny<ClientJwtEncryption>()))
            .Callback<TenantDefinition, JsonWebToken, ClientInfo, ClientJwtEncryption>((_, jwt, _, _) => capturedToken = jwt)
            .ReturnsAsync(EncodedToken);

        await _service.CreateIdentityTokenAsync(SingleIssuer.Tenant, new IdentityTokenRequest(authSession, authContext, clientInfo, true, null, AccessToken, null));

        Assert.NotNull(capturedToken);
        var atHash = capturedToken.Payload[IanaClaimTypes.AtHash];
        Assert.NotNull(atHash);
        Assert.IsType<string>(atHash?.GetValue<string>());
        Assert.NotEmpty(atHash.GetValue<string>());
    }

    [Fact]
    public async Task CreateIdentityToken_WithCodeAndToken_ShouldIncludeBothHashes()
    {
        var authSession = CreateAuthSession();
        var authContext = CreateAuthorizationContext();
        var clientInfo = CreateClientInfo();
        var userClaims = CreateUserClaims();

        _userClaimsProvider
            .Setup(p => p.GetUserClaimsAsync(TestTenant.Matched, authSession, authContext.Scope, null, clientInfo))
            .ReturnsAsync(userClaims);

        JsonWebToken? capturedToken = null;
        _jwtFormatter
            .Setup(f => f.FormatAsync(TestTenant.Matched, It.IsAny<JsonWebToken>(), clientInfo, It.IsAny<ClientJwtEncryption>()))
            .Callback<TenantDefinition, JsonWebToken, ClientInfo, ClientJwtEncryption>((_, jwt, _, _) => capturedToken = jwt)
            .ReturnsAsync(EncodedToken);

        await _service.CreateIdentityTokenAsync(SingleIssuer.Tenant, new IdentityTokenRequest(authSession, authContext, clientInfo, true, AuthCode, AccessToken, null));

        Assert.NotNull(capturedToken);
        var cHash = capturedToken.Payload[IanaClaimTypes.CHash];
        var atHash = capturedToken.Payload[IanaClaimTypes.AtHash];

        Assert.NotNull(cHash);
        Assert.NotNull(atHash);
        Assert.NotEmpty(cHash.GetValue<string>());
        Assert.NotEmpty(atHash.GetValue<string>());
        Assert.NotEqual(cHash.GetValue<string>(), atHash.GetValue<string>());
    }

    // OpenID Connect Core 1.0 section 3.1.3.6: the hash is the one matching the signing algorithm, left half.
    [Theory]
    [InlineData(SigningAlgorithms.ES256, 16)] // SHA-256: 32-byte digest, left half 16
    [InlineData(SigningAlgorithms.PS384, 24)] // SHA-384: 48-byte digest, left half 24
    [InlineData(SigningAlgorithms.ES512, 32)] // SHA-512: 64-byte digest, left half 32
    public async Task CreateIdentityToken_NonRs256Algorithm_ProducesHashesOfCorrectSize(
        string signingAlgorithm, int expectedHalfDigestBytes)
    {
        var authSession = CreateAuthSession();
        var authContext = CreateAuthorizationContext();
        var clientInfo = CreateClientInfo(signingAlgorithm: signingAlgorithm);
        var userClaims = CreateUserClaims();

        _userClaimsProvider
            .Setup(p => p.GetUserClaimsAsync(TestTenant.Matched, authSession, authContext.Scope, null, clientInfo))
            .ReturnsAsync(userClaims);

        JsonWebToken? capturedToken = null;
        _jwtFormatter
            .Setup(f => f.FormatAsync(TestTenant.Matched, It.IsAny<JsonWebToken>(), clientInfo, It.IsAny<ClientJwtEncryption>()))
            .Callback<TenantDefinition, JsonWebToken, ClientInfo, ClientJwtEncryption>((_, jwt, _, _) => capturedToken = jwt)
            .ReturnsAsync(EncodedToken);

        await _service.CreateIdentityTokenAsync(SingleIssuer.Tenant, new IdentityTokenRequest(authSession, authContext, clientInfo, true, AuthCode, AccessToken, null));

        Assert.NotNull(capturedToken);
        var cHash = capturedToken.Payload[IanaClaimTypes.CHash]?.GetValue<string>();
        var atHash = capturedToken.Payload[IanaClaimTypes.AtHash]?.GetValue<string>();
        Assert.NotNull(cHash);
        Assert.NotNull(atHash);
        Assert.Equal(expectedHalfDigestBytes, Base64Url.DecodeFromChars(cHash).Length);
        Assert.Equal(expectedHalfDigestBytes, Base64Url.DecodeFromChars(atHash).Length);
    }

    [Fact]
    public async Task CreateIdentityToken_WithNullAuthCode_ShouldNotIncludeCodeHash()
    {
        var authSession = CreateAuthSession();
        var authContext = CreateAuthorizationContext();
        var clientInfo = CreateClientInfo();
        var userClaims = CreateUserClaims();

        _userClaimsProvider
            .Setup(p => p.GetUserClaimsAsync(TestTenant.Matched, authSession, authContext.Scope, null, clientInfo))
            .ReturnsAsync(userClaims);

        JsonWebToken? capturedToken = null;
        _jwtFormatter
            .Setup(f => f.FormatAsync(TestTenant.Matched, It.IsAny<JsonWebToken>(), clientInfo, It.IsAny<ClientJwtEncryption>()))
            .Callback<TenantDefinition, JsonWebToken, ClientInfo, ClientJwtEncryption>((_, jwt, _, _) => capturedToken = jwt)
            .ReturnsAsync(EncodedToken);

        await _service.CreateIdentityTokenAsync(SingleIssuer.Tenant, new IdentityTokenRequest(authSession, authContext, clientInfo, true, null, null, null));

        Assert.NotNull(capturedToken);
        Assert.False(capturedToken.Payload.Json.ContainsKey(IanaClaimTypes.CHash));
        Assert.False(capturedToken.Payload.Json.ContainsKey(IanaClaimTypes.AtHash));
    }

    // The worked example of FAPI 1.0 Part 2 Appendix A; section 5.2.2.1 requires s_hash for a given state.
    [Fact]
    public async Task CreateIdentityToken_WithState_IncludesTheStateHashOfTheFapiExample()
    {
        var token = await CreateTokenWithStateAsync("VgSUIEnflnDxTe1vAtr54o");

        Assert.Equal("9s6CBbOxiKE65d9-Qr0QIQ", token.Payload[IanaClaimTypes.SHash]?.GetValue<string>());
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public async Task CreateIdentityToken_WithoutState_OmitsTheStateHash(string? state)
    {
        var token = await CreateTokenWithStateAsync(state);

        Assert.False(token.Payload.Json.ContainsKey(IanaClaimTypes.SHash));
    }

    private async Task<JsonWebToken> CreateTokenWithStateAsync(string? state)
    {
        var authSession = CreateAuthSession();
        var authContext = CreateAuthorizationContext();
        var clientInfo = CreateClientInfo(signingAlgorithm: SigningAlgorithms.PS256);

        _userClaimsProvider
            .Setup(p => p.GetUserClaimsAsync(TestTenant.Matched, authSession, authContext.Scope, null, clientInfo))
            .ReturnsAsync(CreateUserClaims());

        JsonWebToken? capturedToken = null;
        _jwtFormatter
            .Setup(f => f.FormatAsync(TestTenant.Matched, It.IsAny<JsonWebToken>(), clientInfo, It.IsAny<ClientJwtEncryption>()))
            .Callback<TenantDefinition, JsonWebToken, ClientInfo, ClientJwtEncryption>((_, jwt, _, _) => capturedToken = jwt)
            .ReturnsAsync(EncodedToken);

        await _service.CreateIdentityTokenAsync(SingleIssuer.Tenant, new IdentityTokenRequest(authSession, authContext, clientInfo, true, AuthCode, null, state));

        Assert.NotNull(capturedToken);
        return capturedToken;
    }

    [Fact]
    public async Task CreateIdentityToken_WithRequestedClaims_ShouldPassToProvider()
    {
        var authSession = CreateAuthSession();
        var requestedClaims = new Dictionary<string, RequestedClaimDetails>
        {
            ["email"] = new RequestedClaimDetails { Essential = true },
            ["phone_number"] = new RequestedClaimDetails()
        };
        var authContext = new AuthorizationContext(ClientId, [Scopes.OpenId], null)
        {
            RequestedClaims = new RequestedClaims { IdToken = requestedClaims }
        };
        var clientInfo = CreateClientInfo();
        var userClaims = CreateUserClaims();

        _userClaimsProvider
            .Setup(p => p.GetUserClaimsAsync(
                TestTenant.Matched,
                authSession,
                authContext.Scope,
                It.Is<ICollection<KeyValuePair<string, RequestedClaimDetails>>>(
                    claims => claims != null && claims.Count == 2 &&
                             claims.Any(c => c.Key == "email") &&
                             claims.Any(c => c.Key == "phone_number")),
                clientInfo))
            .ReturnsAsync(userClaims);

        _jwtFormatter
            .Setup(f => f.FormatAsync(TestTenant.Matched, It.IsAny<JsonWebToken>(), clientInfo, It.IsAny<ClientJwtEncryption>()))
            .ReturnsAsync(EncodedToken);

        await _service.CreateIdentityTokenAsync(SingleIssuer.Tenant, new IdentityTokenRequest(authSession, authContext, clientInfo, true, null, null, null));

        _userClaimsProvider.Verify(
            p => p.GetUserClaimsAsync(
                TestTenant.Matched,
                authSession,
                authContext.Scope,
                It.Is<ICollection<KeyValuePair<string, RequestedClaimDetails>>>(
                    claims => claims != null && claims.Count == 2 &&
                             claims.Any(c => c.Key == "email") &&
                             claims.Any(c => c.Key == "phone_number")),
                clientInfo),
            Times.Once);
    }

    [Fact]
    public async Task CreateIdentityToken_ShouldReturnEncodedToken()
    {
        var authSession = CreateAuthSession();
        var authContext = CreateAuthorizationContext();
        var clientInfo = CreateClientInfo();
        var userClaims = CreateUserClaims();

        _userClaimsProvider
            .Setup(p => p.GetUserClaimsAsync(TestTenant.Matched, authSession, authContext.Scope, null, clientInfo))
            .ReturnsAsync(userClaims);

        _jwtFormatter
            .Setup(f => f.FormatAsync(TestTenant.Matched, It.IsAny<JsonWebToken>(), clientInfo, It.IsAny<ClientJwtEncryption>()))
            .ReturnsAsync(EncodedToken);

        var result = await _service.CreateIdentityTokenAsync(SingleIssuer.Tenant, new IdentityTokenRequest(authSession, authContext, clientInfo, true, null, null, null));

        var issued = result!.Value.GetSuccess();
        Assert.NotNull(issued);
        Assert.NotNull(issued.Token);
        Assert.Equal(EncodedToken, issued.EncodedJwt);
    }

    [Fact]
    public async Task CreateIdentityToken_ShouldCallFormatterOnce()
    {
        var authSession = CreateAuthSession();
        var authContext = CreateAuthorizationContext();
        var clientInfo = CreateClientInfo();
        var userClaims = CreateUserClaims();

        _userClaimsProvider
            .Setup(p => p.GetUserClaimsAsync(TestTenant.Matched, authSession, authContext.Scope, null, clientInfo))
            .ReturnsAsync(userClaims);

        _jwtFormatter
            .Setup(f => f.FormatAsync(TestTenant.Matched, It.IsAny<JsonWebToken>(), clientInfo, It.IsAny<ClientJwtEncryption>()))
            .ReturnsAsync(EncodedToken);

        await _service.CreateIdentityTokenAsync(SingleIssuer.Tenant, new IdentityTokenRequest(authSession, authContext, clientInfo, true, null, null, null));

        _jwtFormatter.Verify(f => f.FormatAsync(TestTenant.Matched, It.IsAny<JsonWebToken>(), clientInfo, It.IsAny<ClientJwtEncryption>()), Times.Once);
    }

    private static AuthSession CreateAuthSession() =>
        new(
            Subject: UserId,
            SessionId: SessionId,
            AuthenticationTime: new DateTimeOffset(2024, 1, 15, 11, 50, 0, TimeSpan.Zero),
            IdentityProvider: "local");

    private static AuthorizationContext CreateAuthorizationContext() =>
        new(ClientId, [Scopes.OpenId, Scopes.Profile], null);

    private static ClientInfo CreateClientInfo(
        TimeSpan? identityTokenExpiresIn = null,
        string signingAlgorithm = SigningAlgorithms.RS256)
    {
        var clientInfo = new ClientInfo(ClientId)
        {
            IdentityTokenSignedResponseAlgorithm = signingAlgorithm
        };

        if (identityTokenExpiresIn.HasValue)
            clientInfo.IdentityTokenExpiresIn = identityTokenExpiresIn.Value;

        return clientInfo;
    }

    // OpenID Connect Core 1.0 section 5.5.1.1: an essential acr that names values and cannot be met
    // "MUST" be treated as a failed authentication.
    [Fact]
    public async Task AnEssentialAcr_TheSessionCannotMeet_IssuesNoToken()
    {
        var authSession = CreateAuthSession() with { AuthContextClassRef = "urn:example:loa1" };

        var token = await CreateTokenForRequestedAcrAsync(
            authSession,
            new RequestedClaimDetails { Essential = true, Values = ["urn:example:loa3"] });

        Assert.Null(token);
    }

    [Fact]
    public async Task AnEssentialAcr_TheSessionMeets_IssuesTheToken()
    {
        var authSession = CreateAuthSession() with { AuthContextClassRef = "urn:example:loa3" };

        var token = await CreateTokenForRequestedAcrAsync(
            authSession,
            new RequestedClaimDetails { Essential = true, Values = ["urn:example:loa2", "urn:example:loa3"] });

        Assert.NotNull(token);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    [InlineData(null)]
    public async Task AnAcrRequestNamingNoValue_IssuesTheToken(bool? essential)
    {
        var authSession = CreateAuthSession() with { AuthContextClassRef = "urn:example:loa1" };

        var token = await CreateTokenForRequestedAcrAsync(
            authSession,
            new RequestedClaimDetails { Essential = essential });

        Assert.NotNull(token);
    }

    [Fact]
    public async Task AVoluntaryAcr_TheSessionCannotMeet_IssuesTheToken()
    {
        var authSession = CreateAuthSession() with { AuthContextClassRef = "urn:example:loa1" };

        var token = await CreateTokenForRequestedAcrAsync(
            authSession,
            new RequestedClaimDetails { Values = ["urn:example:loa3"] });

        Assert.NotNull(token);
    }

    // Section 5.5.1.1 is written for the ID token only.
    [Fact]
    public async Task AnEssentialAcr_InTheUserInfoHalf_IssuesTheToken()
    {
        var authSession = CreateAuthSession() with { AuthContextClassRef = "urn:example:loa1" };
        var authContext = new AuthorizationContext(ClientId, [Scopes.OpenId], null)
        {
            RequestedClaims = new RequestedClaims
            {
                UserInfo = new Dictionary<string, RequestedClaimDetails>
                {
                    [IanaClaimTypes.Acr] =
                        new() { Essential = true, Values = ["urn:example:loa3"] },
                },
            },
        };

        var token = await CreateTokenAsync(authSession, authContext);

        Assert.NotNull(token);
    }

    // A request read off the wire holds JsonElement values; one round-tripped by request_uri holds strings.
    [Theory]
    [InlineData("urn:example:loa1", false)]
    [InlineData("urn:example:loa3", true)]
    public async Task AnEssentialAcrReadOffTheWire_IsComparedLikeAnyOther(string sessionAcr, bool expectToken)
    {
        var authSession = CreateAuthSession() with { AuthContextClassRef = sessionAcr };
        var requestedFromJson = JsonSerializer.Deserialize<RequestedClaimDetails>(
            """{"essential": true, "values": ["urn:example:loa3"]}""");

        var token = await CreateTokenForRequestedAcrAsync(authSession, requestedFromJson!);

        Assert.Equal(expectToken, token is not null);
    }

    [Fact]
    public async Task AnEssentialAcr_NamingAnEmptyChoice_IssuesNoToken()
    {
        var authSession = CreateAuthSession() with { AuthContextClassRef = "urn:example:loa1" };

        var token = await CreateTokenForRequestedAcrAsync(
            authSession,
            new RequestedClaimDetails { Essential = true, Values = [] });

        Assert.Null(token);
    }

    // The session holds the value outside the choice, so a reader dropping values would issue a token.
    [Fact]
    public async Task AnEssentialAcr_WhoseValueIsOutsideItsOwnChoice_IssuesNoToken()
    {
        var authSession = CreateAuthSession() with { AuthContextClassRef = "urn:example:loa3" };

        var token = await CreateTokenForRequestedAcrAsync(
            authSession,
            new RequestedClaimDetails
            {
                Essential = true,
                Value = "urn:example:loa3",
                Values = ["urn:example:loa1"],
            });

        Assert.Null(token);
    }

    [Fact]
    public async Task AnEssentialAcr_WhoseQualifiersAgreeOnAnotherLevel_IssuesNoToken()
    {
        var authSession = CreateAuthSession() with { AuthContextClassRef = "urn:example:loa2" };

        var token = await CreateTokenForRequestedAcrAsync(
            authSession,
            new RequestedClaimDetails
            {
                Essential = true,
                Value = "urn:example:loa3",
                Values = ["urn:example:loa2", "urn:example:loa3"],
            });

        Assert.Null(token);
    }

    [Fact]
    public async Task AnEssentialAcr_WhoseValueMatchesItsChoiceOnlyInCase_IssuesNoToken()
    {
        var authSession = CreateAuthSession() with { AuthContextClassRef = "URN:EXAMPLE:LOA3" };

        var token = await CreateTokenForRequestedAcrAsync(
            authSession,
            new RequestedClaimDetails
            {
                Essential = true,
                Value = "URN:EXAMPLE:LOA3",
                Values = ["urn:example:loa3"],
            });

        Assert.Null(token);
    }

    [Theory]
    [InlineData("urn:example:loa1", false)]
    [InlineData("urn:example:loa3", true)]
    public async Task AnEssentialAcr_NamingASingleValue_IsComparedLikeAChoice(string sessionAcr, bool expectToken)
    {
        var authSession = CreateAuthSession() with { AuthContextClassRef = sessionAcr };

        var token = await CreateTokenForRequestedAcrAsync(
            authSession,
            new RequestedClaimDetails { Essential = true, Value = "urn:example:loa3" });

        Assert.Equal(expectToken, token is not null);
    }

    // Section 5.5.1 matches claim values by equality, so case matters.
    [Fact]
    public async Task AnEssentialAcr_DifferingOnlyInCase_IssuesNoToken()
    {
        var authSession = CreateAuthSession() with { AuthContextClassRef = "urn:example:LOA3" };

        var token = await CreateTokenForRequestedAcrAsync(
            authSession,
            new RequestedClaimDetails { Essential = true, Values = ["urn:example:loa3"] });

        Assert.Null(token);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AnEssentialAcr_MixingALevelWithSomethingElse_IssuesNoToken(bool throughTheStore)
    {
        var authSession = CreateAuthSession() with { AuthContextClassRef = "urn:example:loa3" };
        var stored = new RequestedClaimDetails { Essential = true, Values = ["urn:example:loa3", 42] };
        var readInline = JsonSerializer.Deserialize<RequestedClaimDetails>(
            """{"essential": true, "values": ["urn:example:loa3", 42]}""")!;

        var token = await CreateTokenForRequestedAcrAsync(
            authSession,
            throughTheStore ? stored : readInline);

        Assert.Null(token);
    }

    [Fact]
    public async Task AnEssentialAcr_AgainstASessionRecordingNoLevel_IssuesNoToken()
    {
        var authSession = CreateAuthSession();
        Assert.Null(authSession.AuthContextClassRef);

        var token = await CreateTokenForRequestedAcrAsync(
            authSession,
            new RequestedClaimDetails { Essential = true, Values = ["urn:example:loa3"] });

        Assert.Null(token);
    }


    [Theory]
    [InlineData(true, true)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(false, false)]
    public async Task AnEssentialAcr_NamingSomethingThatIsNotALevel_IssuesNoToken(
        bool inTheChoice,
        bool throughTheStore)
    {
        var authSession = CreateAuthSession() with { AuthContextClassRef = "urn:example:loa3" };
        var member = inTheChoice ? "values\": [42]" : "value\": 42";
        object? notALevel = inTheChoice ? null : 42;
        object[]? choiceOfNotALevel = inTheChoice ? [42] : null;
        var stored = new RequestedClaimDetails
        {
            Essential = true,
            Value = notALevel,
            Values = choiceOfNotALevel,
        };
        var readInline = JsonSerializer.Deserialize<RequestedClaimDetails>(
            $"{{\"essential\": true, \"{member}}}")!;
        var requested = throughTheStore ? stored : readInline;

        var token = await CreateTokenForRequestedAcrAsync(authSession, requested);

        Assert.Null(token);
    }

    private Task<EncodedJsonWebToken?> CreateTokenForRequestedAcrAsync(
        AuthSession authSession,
        RequestedClaimDetails acr)
    {
        var authContext = new AuthorizationContext(ClientId, [Scopes.OpenId], null)
        {
            RequestedClaims = new RequestedClaims
            {
                IdToken = new Dictionary<string, RequestedClaimDetails>
                {
                    [IanaClaimTypes.Acr] = acr,
                },
            },
        };

        return CreateTokenAsync(authSession, authContext);
    }

    private async Task<EncodedJsonWebToken?> CreateTokenAsync(
        AuthSession authSession,
        AuthorizationContext authContext)
    {
        var clientInfo = CreateClientInfo();

        _userClaimsProvider
            .Setup(p => p.GetUserClaimsAsync(
                TestTenant.Matched,
                authSession,
                authContext.Scope,
                It.IsAny<ICollection<KeyValuePair<string, RequestedClaimDetails>>>(),
                clientInfo))
            .ReturnsAsync(CreateUserClaims());

        _jwtFormatter
            .Setup(f => f.FormatAsync(TestTenant.Matched, It.IsAny<JsonWebToken>(), clientInfo, It.IsAny<ClientJwtEncryption>()))
            .ReturnsAsync(EncodedToken);

        var created = await _service.CreateIdentityTokenAsync(SingleIssuer.Tenant, new IdentityTokenRequest(authSession, authContext, clientInfo, true, null, null, null));
        return created?.GetSuccess();
    }

    private static JsonObject CreateUserClaims() => new()
    {
        ["sub"] = UserId,
        ["name"] = "Test User"
    };
}
