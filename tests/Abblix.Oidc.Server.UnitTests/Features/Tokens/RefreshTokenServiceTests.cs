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
using System.Text.Json.Nodes;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.PairwiseIdentifiers;
using Abblix.Oidc.Server.Features.RandomGenerators;
using Abblix.Oidc.Server.Features.Storages;
using Abblix.Oidc.Server.Features.Tokens;
using Abblix.Oidc.Server.Features.Tokens.Formatters;
using Abblix.Oidc.Server.Features.Tokens.Revocation;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Moq;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.Tokens;

public class RefreshTokenServiceTests
{
    private static readonly string Issuer = TestConstants.DefaultIssuer.OriginalString;
    private const string ClientId = "test_client_123";
    private const string UserId = "user_456";
    private const string SessionId = "session_789";
    private const string TokenId = "token_abc123";
    private const string GrantId = "grant_xyz789";
    private const string OldTokenId = "old_token_xyz";
    private const string EncodedToken = "eyJhbGciOiJSUzI1NiIsInR5cCI6InZuZC5hYmJsaXgucmVmcmVzaCtqd3QifQ.eyJzdWIiOiJ1c2VyXzQ1NiJ9.signature";

    private readonly Mock<IAuthServiceJwtFormatter> _jwtFormatter;
    private readonly Mock<ITokenRegistry> _tokenRegistry;
    private readonly RefreshTokenService _service;
    private readonly DateTimeOffset _currentTime = new(2024, 1, 15, 12, 0, 0, TimeSpan.Zero);

    public RefreshTokenServiceTests()
    {
        var timeProvider = new FakeTimeProvider(_currentTime);

        var tokenIdGenerator = new Mock<ITokenIdGenerator>(MockBehavior.Strict);
        tokenIdGenerator.Setup(g => g.GenerateTokenId()).Returns(TokenId);

        _jwtFormatter = new Mock<IAuthServiceJwtFormatter>(MockBehavior.Strict);

        _tokenRegistry = new Mock<ITokenRegistry>(MockBehavior.Strict);

        _service = new RefreshTokenService(
            timeProvider,
            tokenIdGenerator.Object,
            _jwtFormatter.Object,
            _tokenRegistry.Object,
            new GrantRevocation(_tokenRegistry.Object),
            new FixedSubjectTypeConverter(new SubjectTypeConverter()),
            Options.Create(new OidcOptions()),
            SingleIssuer.LicensedCatalog);
    }

    [Fact]
    public async Task CreateRefreshToken_ShouldSetCorrectJwtHeader()
    {
        var authSession = CreateAuthSession();
        var authContext = CreateAuthorizationContext();
        var clientInfo = CreateClientInfo();

        JsonWebToken? capturedToken = null;
        _jwtFormatter
            .Setup(f => f.FormatAsync(TestTenant.Matched, It.IsAny<JsonWebToken>(), It.IsAny<ClientInfo?>(), It.IsAny<ServiceJwtEncryption>()))
            .Callback<TenantDefinition, JsonWebToken, ClientInfo?, ServiceJwtEncryption>((_, jwt, _, _) => capturedToken = jwt)
            .ReturnsAsync(EncodedToken);

        await _service.CreateRefreshTokenAsync(SingleIssuer.Tenant, authSession, authContext, clientInfo, null, GrantId);

        Assert.NotNull(capturedToken);
        Assert.Equal(JwtTypes.RefreshToken, capturedToken.Header.Type);
        Assert.Equal(SigningAlgorithms.RS256, capturedToken.Header.Algorithm);
    }

    [Fact]
    public async Task CreateRefreshToken_NewToken_ShouldSetCorrectTimestampsAndMetadata()
    {
        var authSession = CreateAuthSession();
        var authContext = CreateAuthorizationContext();
        var absoluteExpiry = TimeSpan.FromHours(8);
        var clientInfo = CreateClientInfo(refreshTokenOptions: new RefreshTokenOptions
        {
            AbsoluteExpiresIn = absoluteExpiry,
            SlidingExpiresIn = null,
        });

        JsonWebToken? capturedToken = null;
        _jwtFormatter
            .Setup(f => f.FormatAsync(TestTenant.Matched, It.IsAny<JsonWebToken>(), It.IsAny<ClientInfo?>(), It.IsAny<ServiceJwtEncryption>()))
            .Callback<TenantDefinition, JsonWebToken, ClientInfo?, ServiceJwtEncryption>((_, jwt, _, _) => capturedToken = jwt)
            .ReturnsAsync(EncodedToken);

        await _service.CreateRefreshTokenAsync(SingleIssuer.Tenant, authSession, authContext, clientInfo, null, GrantId);

        Assert.NotNull(capturedToken);
        Assert.Equal(_currentTime, capturedToken.Payload.IssuedAt);
        Assert.Equal(_currentTime, capturedToken.Payload.NotBefore);
        Assert.Equal(_currentTime + absoluteExpiry, capturedToken.Payload.ExpiresAt);
        Assert.Equal(Issuer, capturedToken.Payload.Issuer);
        Assert.Equal(TokenId, capturedToken.Payload.JwtId);
    }

    // The only recipient of a refresh token is its issuer, so naming the issuer lets the audience be checked.
    [Fact]
    public async Task CreateRefreshToken_ShouldSetAudienceToIssuer()
    {
        var authSession = CreateAuthSession();
        var authContext = CreateAuthorizationContext();
        var clientInfo = CreateClientInfo();

        JsonWebToken? capturedToken = null;
        _jwtFormatter
            .Setup(f => f.FormatAsync(TestTenant.Matched, It.IsAny<JsonWebToken>(), It.IsAny<ClientInfo?>(), It.IsAny<ServiceJwtEncryption>()))
            .Callback<TenantDefinition, JsonWebToken, ClientInfo?, ServiceJwtEncryption>((_, jwt, _, _) => capturedToken = jwt)
            .ReturnsAsync(EncodedToken);

        await _service.CreateRefreshTokenAsync(SingleIssuer.Tenant, authSession, authContext, clientInfo, null, GrantId);

        Assert.NotNull(capturedToken);
        Assert.Single(capturedToken.Payload.Audiences);
        Assert.Equal(Issuer, capturedToken.Payload.Audiences.Single());
    }

    [Fact]
    public async Task CreateRefreshToken_ShouldApplyAuthSessionClaims()
    {
        var authTime = _currentTime.AddMinutes(-10);
        var authSession = new AuthSession(
            Subject: UserId,
            SessionId: SessionId,
            AuthenticationTime: authTime,
            IdentityProvider: "google");

        var authContext = CreateAuthorizationContext();
        var clientInfo = CreateClientInfo();

        JsonWebToken? capturedToken = null;
        _jwtFormatter
            .Setup(f => f.FormatAsync(TestTenant.Matched, It.IsAny<JsonWebToken>(), It.IsAny<ClientInfo?>(), It.IsAny<ServiceJwtEncryption>()))
            .Callback<TenantDefinition, JsonWebToken, ClientInfo?, ServiceJwtEncryption>((_, jwt, _, _) => capturedToken = jwt)
            .ReturnsAsync(EncodedToken);

        await _service.CreateRefreshTokenAsync(SingleIssuer.Tenant, authSession, authContext, clientInfo, null, GrantId);

        Assert.NotNull(capturedToken);
        Assert.Equal(UserId, capturedToken.Payload.Subject);
        Assert.Equal(SessionId, capturedToken.Payload.SessionId);
    }

    [Fact]
    public async Task CreateRefreshToken_ShouldApplyAuthorizationContextClaims()
    {
        var authSession = CreateAuthSession();
        var scopes = new[] { Scopes.OpenId, Scopes.Profile, Scopes.OfflineAccess };
        var authContext = new AuthorizationContext(ClientId, scopes, null);

        var clientInfo = CreateClientInfo();

        JsonWebToken? capturedToken = null;
        _jwtFormatter
            .Setup(f => f.FormatAsync(TestTenant.Matched, It.IsAny<JsonWebToken>(), It.IsAny<ClientInfo?>(), It.IsAny<ServiceJwtEncryption>()))
            .Callback<TenantDefinition, JsonWebToken, ClientInfo?, ServiceJwtEncryption>((_, jwt, _, _) => capturedToken = jwt)
            .ReturnsAsync(EncodedToken);

        await _service.CreateRefreshTokenAsync(SingleIssuer.Tenant, authSession, authContext, clientInfo, null, GrantId);

        Assert.NotNull(capturedToken);
        Assert.Equal(ClientId, capturedToken.Payload.ClientId);
        Assert.Equal(scopes, capturedToken.Payload.Scope);
    }

    // FAPI 2.0 section 5.3.2.1: the server "shall not use refresh token rotation except in extraordinary
    // circumstances", whatever the client registered.
    [Fact]
    public async Task TrySpend_WithRenewalUnderFapi2_ShouldNotSupersedeOldToken()
    {
        var clientInfo = CreateClientInfo(refreshTokenOptions: new RefreshTokenOptions
        {
            ReusePolicy = RefreshTokenReusePolicy.Rotate,
            AbsoluteExpiresIn = TimeSpan.FromHours(8),
        });
        clientInfo.SecurityProfile = ClientSecurityProfile.Fapi2;

        var oldToken = new JsonWebToken
        {
            Payload =
            {
                JwtId = OldTokenId,
                IssuedAt = _currentTime.AddHours(-4),
                ExpiresAt = _currentTime.AddHours(4),
            }
        };

        await _service.TrySpendAsync(SingleIssuer.Tenant, oldToken, clientInfo);

        _tokenRegistry.Verify(
            r => r.TrySetStatusAsync(It.IsAny<TenantDefinition>(), It.IsAny<string>(), It.IsAny<JsonWebTokenStatus>(), It.IsAny<DateTimeOffset>()),
            Times.Never);
    }

    // Used, not Revoked: a replay of a superseded token is the breach signal of RFC 9700 section 4.14.2.
    [Fact]
    public async Task TrySpend_WithRenewalAndNoReuse_ShouldMarkOldTokenSuperseded()
    {
        var clientInfo = CreateClientInfo(refreshTokenOptions: new RefreshTokenOptions
        {
            ReusePolicy = RefreshTokenReusePolicy.Rotate,
            AbsoluteExpiresIn = TimeSpan.FromHours(8),
        });

        var oldTokenExpiry = _currentTime.AddHours(4);
        var oldToken = new JsonWebToken
        {
            Payload =
            {
                JwtId = OldTokenId,
                IssuedAt = _currentTime.AddHours(-4),
                ExpiresAt = oldTokenExpiry,
            }
        };

        _tokenRegistry
            .Setup(r => r.TrySetStatusAsync(TestTenant.Matched, OldTokenId, JsonWebTokenStatus.Used, oldTokenExpiry))
            .ReturnsAsync(true);

        await _service.TrySpendAsync(SingleIssuer.Tenant, oldToken, clientInfo);

        _tokenRegistry.Verify(
            r => r.TrySetStatusAsync(TestTenant.Matched, OldTokenId, JsonWebTokenStatus.Used, oldTokenExpiry),
            Times.Once);
    }

    [Fact]
    public async Task CreateRefreshToken_ShouldJoinTheFamilyItIsGiven()
    {
        var authSession = CreateAuthSession();
        var authContext = CreateAuthorizationContext();
        var clientInfo = CreateClientInfo();

        JsonWebToken? capturedToken = null;
        _jwtFormatter
            .Setup(f => f.FormatAsync(TestTenant.Matched, It.IsAny<JsonWebToken>(), It.IsAny<ClientInfo?>(), It.IsAny<ServiceJwtEncryption>()))
            .Callback<TenantDefinition, JsonWebToken, ClientInfo?, ServiceJwtEncryption>((_, jwt, _, _) => capturedToken = jwt)
            .ReturnsAsync(EncodedToken);

        await _service.CreateRefreshTokenAsync(SingleIssuer.Tenant, authSession, authContext, clientInfo, refreshToken: null, grantId: GrantId);

        Assert.NotNull(capturedToken);
        Assert.Equal(GrantId, capturedToken.Payload.GrantId);
    }

    [Fact]
    public async Task TrySpend_WithRenewalAndReuse_ShouldNotRevokeOldToken()
    {
        var clientInfo = CreateClientInfo(refreshTokenOptions: new RefreshTokenOptions
        {
            ReusePolicy = RefreshTokenReusePolicy.Reuse,
            AbsoluteExpiresIn = TimeSpan.FromHours(8),
        });

        var oldToken = new JsonWebToken
        {
            Payload =
            {
                JwtId = OldTokenId,
                IssuedAt = _currentTime.AddHours(-4),
                ExpiresAt = _currentTime.AddHours(4),
            }
        };

        await _service.TrySpendAsync(SingleIssuer.Tenant, oldToken, clientInfo);

        _tokenRegistry.Verify(
            r => r.TrySetStatusAsync(It.IsAny<TenantDefinition>(), It.IsAny<string>(), It.IsAny<JsonWebTokenStatus>(), It.IsAny<DateTimeOffset>()),
            Times.Never);
    }

    // The absolute lifetime is counted from the first issue, so renewal keeps iat.
    [Fact]
    public async Task CreateRefreshToken_WithRenewal_ShouldPreserveOriginalIssuedAt()
    {
        var authSession = CreateAuthSession();
        var authContext = CreateAuthorizationContext();
        var clientInfo = CreateClientInfo(refreshTokenOptions: new RefreshTokenOptions
        {
            // Long enough that -2h + 10h > now
            AbsoluteExpiresIn = TimeSpan.FromHours(10),
            SlidingExpiresIn = null,
            ReusePolicy = RefreshTokenReusePolicy.Reuse,
        });

        var originalIssuedAt = _currentTime.AddHours(-2);
        var oldToken = new JsonWebToken
        {
            Payload =
            {
                JwtId = OldTokenId,
                IssuedAt = originalIssuedAt,
                ExpiresAt = originalIssuedAt + TimeSpan.FromHours(10),
            }
        };

        JsonWebToken? capturedToken = null;
        _jwtFormatter
            .Setup(f => f.FormatAsync(TestTenant.Matched, It.IsAny<JsonWebToken>(), It.IsAny<ClientInfo?>(), It.IsAny<ServiceJwtEncryption>()))
            .Callback<TenantDefinition, JsonWebToken, ClientInfo?, ServiceJwtEncryption>((_, jwt, _, _) => capturedToken = jwt)
            .ReturnsAsync(EncodedToken);

        var result = await _service.CreateRefreshTokenAsync(SingleIssuer.Tenant, authSession, authContext, clientInfo, oldToken, GrantId);

        Assert.NotNull(result);
        Assert.NotNull(capturedToken);
        Assert.Equal(originalIssuedAt, capturedToken.Payload.IssuedAt);
        Assert.Equal(_currentTime, capturedToken.Payload.NotBefore);
    }

    [Fact]
    public async Task CreateRefreshToken_WithAbsoluteExpiration_ShouldCalculateCorrectExpiry()
    {
        var authSession = CreateAuthSession();
        var authContext = CreateAuthorizationContext();
        var absoluteExpiry = TimeSpan.FromDays(30);
        var clientInfo = CreateClientInfo(refreshTokenOptions: new RefreshTokenOptions
        {
            AbsoluteExpiresIn = absoluteExpiry,
            SlidingExpiresIn = null,
        });

        JsonWebToken? capturedToken = null;
        _jwtFormatter
            .Setup(f => f.FormatAsync(TestTenant.Matched, It.IsAny<JsonWebToken>(), It.IsAny<ClientInfo?>(), It.IsAny<ServiceJwtEncryption>()))
            .Callback<TenantDefinition, JsonWebToken, ClientInfo?, ServiceJwtEncryption>((_, jwt, _, _) => capturedToken = jwt)
            .ReturnsAsync(EncodedToken);

        await _service.CreateRefreshTokenAsync(SingleIssuer.Tenant, authSession, authContext, clientInfo, null, GrantId);

        Assert.NotNull(capturedToken);
        Assert.Equal(_currentTime + absoluteExpiry, capturedToken.Payload.ExpiresAt);
    }

    [Fact]
    public async Task CreateRefreshToken_WithSlidingExpirationShorter_ShouldUseSlidingExpiry()
    {
        var authSession = CreateAuthSession();
        var authContext = CreateAuthorizationContext();
        var originalIssuedAt = _currentTime.AddMinutes(-30);
        var slidingExpiry = TimeSpan.FromHours(2);
        var absoluteExpiry = TimeSpan.FromDays(30);

        var clientInfo = CreateClientInfo(refreshTokenOptions: new RefreshTokenOptions
        {
            AbsoluteExpiresIn = absoluteExpiry,
            SlidingExpiresIn = slidingExpiry,
            // This test isolates expiry math from the rotation status write
            ReusePolicy = RefreshTokenReusePolicy.Reuse,
        });

        var oldToken = new JsonWebToken
        {
            Payload =
            {
                JwtId = OldTokenId,
                IssuedAt = originalIssuedAt,
                ExpiresAt = originalIssuedAt + slidingExpiry,
            }
        };

        JsonWebToken? capturedToken = null;
        _jwtFormatter
            .Setup(f => f.FormatAsync(TestTenant.Matched, It.IsAny<JsonWebToken>(), It.IsAny<ClientInfo?>(), It.IsAny<ServiceJwtEncryption>()))
            .Callback<TenantDefinition, JsonWebToken, ClientInfo?, ServiceJwtEncryption>((_, jwt, _, _) => capturedToken = jwt)
            .ReturnsAsync(EncodedToken);

        var result = await _service.CreateRefreshTokenAsync(SingleIssuer.Tenant, authSession, authContext, clientInfo, oldToken, GrantId);

        Assert.NotNull(result);
        Assert.NotNull(capturedToken);
        // The window slides to now + 2h: past the old expiry (originalIssuedAt + 2h), under the 30-day ceiling.
        var expectedExpiry = _currentTime + slidingExpiry;
        Assert.Equal(expectedExpiry, capturedToken.Payload.ExpiresAt);
        Assert.True(capturedToken.Payload.ExpiresAt > oldToken.Payload.ExpiresAt);
    }

    [Fact]
    public async Task CreateRefreshToken_WithSlidingExpirationLonger_ShouldUseAbsoluteExpiry()
    {
        var authSession = CreateAuthSession();
        var authContext = CreateAuthorizationContext();
        var originalIssuedAt = _currentTime.AddHours(-7);
        var slidingExpiry = TimeSpan.FromHours(10);
        var absoluteExpiry = TimeSpan.FromHours(8);

        var clientInfo = CreateClientInfo(refreshTokenOptions: new RefreshTokenOptions
        {
            AbsoluteExpiresIn = absoluteExpiry,
            SlidingExpiresIn = slidingExpiry,
            // This test isolates expiry math from the rotation status write
            ReusePolicy = RefreshTokenReusePolicy.Reuse,
        });

        var oldToken = new JsonWebToken
        {
            Payload =
            {
                JwtId = OldTokenId,
                IssuedAt = originalIssuedAt,
                ExpiresAt = _currentTime.AddMinutes(30),
            }
        };

        JsonWebToken? capturedToken = null;
        _jwtFormatter
            .Setup(f => f.FormatAsync(TestTenant.Matched, It.IsAny<JsonWebToken>(), It.IsAny<ClientInfo?>(), It.IsAny<ServiceJwtEncryption>()))
            .Callback<TenantDefinition, JsonWebToken, ClientInfo?, ServiceJwtEncryption>((_, jwt, _, _) => capturedToken = jwt)
            .ReturnsAsync(EncodedToken);

        await _service.CreateRefreshTokenAsync(SingleIssuer.Tenant, authSession, authContext, clientInfo, oldToken, GrantId);

        Assert.NotNull(capturedToken);
        // Absolute: -7h + 8h = +1h from now; sliding: -7h + 10h = +3h; the shorter wins
        var expectedExpiry = originalIssuedAt + absoluteExpiry;
        Assert.Equal(expectedExpiry, capturedToken.Payload.ExpiresAt);
    }

    [Fact]
    public async Task CreateRefreshToken_WhenExpired_ShouldReturnNull()
    {
        var authSession = CreateAuthSession();
        var authContext = CreateAuthorizationContext();
        var absoluteExpiry = TimeSpan.FromHours(8);
        var clientInfo = CreateClientInfo(refreshTokenOptions: new RefreshTokenOptions
        {
            AbsoluteExpiresIn = absoluteExpiry,
            SlidingExpiresIn = null,
        });

        var expiredIssuedAt = _currentTime.AddHours(-10);
        var oldToken = new JsonWebToken
        {
            Payload =
            {
                JwtId = OldTokenId,
                IssuedAt = expiredIssuedAt,
                ExpiresAt = expiredIssuedAt + absoluteExpiry,
            }
        };

        var result = await _service.CreateRefreshTokenAsync(SingleIssuer.Tenant, authSession, authContext, clientInfo, oldToken, GrantId);

        Assert.Null(result);
        _jwtFormatter.Verify(f => f.FormatAsync(TestTenant.Matched, It.IsAny<JsonWebToken>(), It.IsAny<ClientInfo?>(), It.IsAny<ServiceJwtEncryption>()), Times.Never);
    }

    [Theory]
    [InlineData(10, false)]
    [InlineData(7, true)]
    public async Task AuthorizeByRefreshToken_JudgesTheTokenByItsClientsCurrentLifetime(int issuedHoursAgo, bool accepted)
    {
        var clientInfo = CreateClientInfo(refreshTokenOptions: new RefreshTokenOptions
        {
            AbsoluteExpiresIn = TimeSpan.FromHours(8),
            SlidingExpiresIn = null,
        });
        var issuedAt = _currentTime.AddHours(-issuedHoursAgo);
        var refreshToken = new JsonWebToken
        {
            Payload =
            {
                JwtId = OldTokenId,
                Subject = UserId,
                SessionId = SessionId,
                AuthenticationTime = issuedAt,
                IdentityProvider = "local",
                ClientId = ClientId,
                Scope = [Scopes.OpenId],
                IssuedAt = issuedAt,
                ExpiresAt = issuedAt + TimeSpan.FromHours(24),
            },
        };

        var authorized = await _service.AuthorizeByRefreshTokenAsync(SingleIssuer.Tenant, refreshToken, clientInfo);

        Assert.Equal(accepted, authorized.TryGetSuccess(out _));
        if (!accepted)
        {
            Assert.Equal(ErrorCodes.InvalidGrant, authorized.GetFailure().Error);
            Assert.Null(await _service.CreateRefreshTokenAsync(
                SingleIssuer.Tenant, CreateAuthSession(), CreateAuthorizationContext(), clientInfo, refreshToken, GrantId));
        }
    }

    [Fact]
    public async Task CreateRefreshToken_ShouldReturnEncodedJsonWebToken()
    {
        var authSession = CreateAuthSession();
        var authContext = CreateAuthorizationContext();
        var clientInfo = CreateClientInfo();

        JsonWebToken? capturedToken = null;
        _jwtFormatter
            .Setup(f => f.FormatAsync(TestTenant.Matched, It.IsAny<JsonWebToken>(), It.IsAny<ClientInfo?>(), It.IsAny<ServiceJwtEncryption>()))
            .Callback<TenantDefinition, JsonWebToken, ClientInfo?, ServiceJwtEncryption>((_, jwt, _, _) => capturedToken = jwt)
            .ReturnsAsync(EncodedToken);

        var result = await _service.CreateRefreshTokenAsync(SingleIssuer.Tenant, authSession, authContext, clientInfo, null, GrantId);

        Assert.NotNull(result);
        Assert.Same(capturedToken, result.Token);
        Assert.Equal(EncodedToken, result.EncodedJwt);
    }

    [Fact]
    public async Task AuthorizeByRefreshToken_ShouldExtractAuthSession()
    {
        var authTime = _currentTime.AddMinutes(-30);
        var refreshToken = new JsonWebToken
        {
            Payload =
            {
                Subject = UserId,
                SessionId = SessionId,
                AuthenticationTime = authTime,
                IdentityProvider = "okta",
                // Required for ToAuthorizationContext
                ClientId = ClientId,
                Scope = [Scopes.OpenId],
                GrantId = GrantId,
            }
        };

        var result = await _service.AuthorizeByRefreshTokenAsync(SingleIssuer.Tenant, refreshToken, CreateClientInfo());

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.Equal(UserId, grant.AuthSession.Subject);
        Assert.Equal(SessionId, grant.AuthSession.SessionId);
        Assert.Equal(authTime, grant.AuthSession.AuthenticationTime);
        Assert.Equal("okta", grant.AuthSession.IdentityProvider);
    }

    [Fact]
    public async Task AuthorizeByRefreshToken_ShouldExtractAuthorizationContext()
    {
        var scopes = new[] { Scopes.OpenId, Scopes.Profile, Scopes.Email };
        var authTime = _currentTime.AddMinutes(-30);
        var refreshToken = new JsonWebToken
        {
            Payload =
            {
                Subject = UserId,
                SessionId = SessionId,
                AuthenticationTime = authTime,
                IdentityProvider = "local",
                ClientId = ClientId,
                Scope = scopes,
                GrantId = GrantId,
            }
        };

        var result = await _service.AuthorizeByRefreshTokenAsync(SingleIssuer.Tenant, refreshToken, CreateClientInfo());

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.Equal(ClientId, grant.Context.ClientId);
        Assert.Equal(scopes, grant.Context.Scope);
    }

    [Fact]
    public async Task AuthorizeByRefreshToken_ShouldReturnRefreshTokenAuthorizedGrant()
    {
        var authTime = _currentTime.AddMinutes(-30);
        var refreshToken = new JsonWebToken
        {
            Payload =
            {
                Subject = UserId,
                SessionId = SessionId,
                AuthenticationTime = authTime,
                IdentityProvider = "local",
                ClientId = ClientId,
                Scope = [Scopes.OpenId],
                GrantId = GrantId,
            }
        };

        var result = await _service.AuthorizeByRefreshTokenAsync(SingleIssuer.Tenant, refreshToken, CreateClientInfo());

        Assert.True(result.TryGetSuccess(out var grant));
        var refreshGrant = Assert.IsType<Abblix.Oidc.Server.Endpoints.Token.Interfaces.RefreshTokenAuthorizedGrant>(grant);
        Assert.Same(refreshToken, refreshGrant.RefreshToken);
    }

    [Theory]
    [InlineData(ClientAuthenticationMethods.TlsClientAuth, false, false, null, true)]
    [InlineData(ClientAuthenticationMethods.SelfSignedTlsClientAuth, false, false, null, true)]
    [InlineData(ClientAuthenticationMethods.TlsClientAuth, false, true, null, false)]
    [InlineData(ClientAuthenticationMethods.SelfSignedTlsClientAuth, false, true, null, false)]
    [InlineData(ClientAuthenticationMethods.TlsClientAuth, false, false, ClientSecurityProfile.Fapi1Advanced, false)]
    [InlineData(ClientAuthenticationMethods.TlsClientAuth, true, false, null, false)]
    [InlineData(ClientAuthenticationMethods.SelfSignedTlsClientAuth, true, false, null, false)]
    [InlineData(ClientAuthenticationMethods.PrivateKeyJwt, true, false, null, false)]
    [InlineData(ClientAuthenticationMethods.PrivateKeyJwt, false, false, null, true)]
    [InlineData(ClientAuthenticationMethods.ClientSecretBasic, true, false, null, true)]
    [InlineData(ClientAuthenticationMethods.ClientSecretBasic, false, false, null, true)]
    [InlineData(ClientAuthenticationMethods.ClientSecretPost, false, false, null, true)]
    [InlineData(ClientAuthenticationMethods.ClientSecretJwt, false, false, null, true)]
    [InlineData(ClientAuthenticationMethods.None, false, false, null, true)]
    [InlineData("urn:example:host-defined", true, false, null, true)]
    public async Task TrySpend_ByDefault_RotatesUnlessTheClientIsAlwaysSenderConstrained(
        string tokenEndpointAuthMethod,
        bool requireDPoP,
        bool certificateBoundAccessTokens,
        ClientSecurityProfile? securityProfile,
        bool supersedesTheOldToken)
    {
        var clientInfo = CreateClientInfo(refreshTokenOptions: new RefreshTokenOptions
        {
            AbsoluteExpiresIn = TimeSpan.FromHours(8),
        });
        clientInfo.TokenEndpointAuthMethod = tokenEndpointAuthMethod;
        clientInfo.RequireDPoP = requireDPoP;
        clientInfo.TlsClientCertificateBoundAccessTokens = certificateBoundAccessTokens;
        clientInfo.SecurityProfile = securityProfile;
        var oldToken = new JsonWebToken
        {
            Payload =
            {
                JwtId = OldTokenId,
                IssuedAt = _currentTime.AddHours(-1),
                ExpiresAt = _currentTime.AddHours(7),
            },
        };

        _tokenRegistry
            .Setup(r => r.TrySetStatusAsync(TestTenant.Matched, OldTokenId, JsonWebTokenStatus.Used, It.IsAny<DateTimeOffset>()))
            .ReturnsAsync(true);

        await _service.TrySpendAsync(SingleIssuer.Tenant, oldToken, clientInfo);

        _tokenRegistry.Verify(
            registry => registry.TrySetStatusAsync(TestTenant.Matched, OldTokenId, JsonWebTokenStatus.Used, It.IsAny<DateTimeOffset>()),
            supersedesTheOldToken ? Times.Once() : Times.Never());
        _tokenRegistry.Verify(
            registry => registry.TrySetStatusAsync(It.IsAny<TenantDefinition>(), OldTokenId, JsonWebTokenStatus.Used, It.IsAny<DateTimeOffset>()),
            supersedesTheOldToken ? Times.Once() : Times.Never());
    }

    [Fact]
    public async Task TrySpend_ByDefault_UnderTenantDefaultFapi1Advanced_KeepsReusingACertificateClientsTokens()
    {
        var clientInfo = CreateClientInfo(refreshTokenOptions: new RefreshTokenOptions
        {
            AbsoluteExpiresIn = TimeSpan.FromHours(8),
        });
        clientInfo.TokenEndpointAuthMethod = ClientAuthenticationMethods.TlsClientAuth;
        var tenant = new TestIssuer { DefaultSecurityProfile = ClientSecurityProfile.Fapi1Advanced }.ToTenant();

        var oldToken = new JsonWebToken
        {
            Payload =
            {
                JwtId = OldTokenId,
                IssuedAt = _currentTime.AddHours(-1),
                ExpiresAt = _currentTime.AddHours(7),
            },
        };

        await _service.TrySpendAsync(tenant, oldToken, clientInfo);

        _tokenRegistry.Verify(
            registry => registry.TrySetStatusAsync(It.IsAny<TenantDefinition>(), It.IsAny<string>(), It.IsAny<JsonWebTokenStatus>(), It.IsAny<DateTimeOffset>()),
            Times.Never);
    }

    [Theory]
    [InlineData(BackchannelTokenDeliveryModes.Ping, false)]
    [InlineData(BackchannelTokenDeliveryModes.Poll, false)]
    [InlineData(null, true)]
    public async Task TrySpend_ByDefault_KeepsReusingWhenEveryAccessTokenComesFromTheTokenEndpoint(
        string? deliveryMode,
        bool codeAndIdToken)
    {
        var clientInfo = CreateClientInfo(refreshTokenOptions: new RefreshTokenOptions
        {
            AbsoluteExpiresIn = TimeSpan.FromHours(8),
        });
        clientInfo.TokenEndpointAuthMethod = ClientAuthenticationMethods.TlsClientAuth;
        clientInfo.TlsClientCertificateBoundAccessTokens = true;
        clientInfo.BackChannelTokenDeliveryMode = deliveryMode;
        if (codeAndIdToken)
            clientInfo.AllowedResponseTypes = [[ResponseTypes.Code], [ResponseTypes.Code, ResponseTypes.IdToken]];

        var oldToken = new JsonWebToken
        {
            Payload =
            {
                JwtId = OldTokenId,
                IssuedAt = _currentTime.AddHours(-1),
                ExpiresAt = _currentTime.AddHours(7),
            },
        };

        await _service.TrySpendAsync(SingleIssuer.Tenant, oldToken, clientInfo);

        _tokenRegistry.Verify(
            registry => registry.TrySetStatusAsync(It.IsAny<TenantDefinition>(), It.IsAny<string>(), It.IsAny<JsonWebTokenStatus>(), It.IsAny<DateTimeOffset>()),
            Times.Never);
    }

    // FAPI 2.0 forbids rotation only because it binds every token; a pushed token is bound by no request.
    [Fact]
    public async Task TrySpend_UnderFapi2WithPushDelivery_Rotates()
    {
        var clientInfo = CreateClientInfo(refreshTokenOptions: new RefreshTokenOptions
        {
            AbsoluteExpiresIn = TimeSpan.FromHours(8),
        });
        clientInfo.TokenEndpointAuthMethod = ClientAuthenticationMethods.TlsClientAuth;
        clientInfo.SecurityProfile = ClientSecurityProfile.Fapi2;
        clientInfo.BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Push;

        var oldToken = new JsonWebToken
        {
            Payload =
            {
                JwtId = OldTokenId,
                IssuedAt = _currentTime.AddHours(-1),
                ExpiresAt = _currentTime.AddHours(7),
            },
        };
        _tokenRegistry
            .Setup(r => r.TrySetStatusAsync(TestTenant.Matched, OldTokenId, JsonWebTokenStatus.Used, It.IsAny<DateTimeOffset>()))
            .ReturnsAsync(true);

        await _service.TrySpendAsync(SingleIssuer.Tenant, oldToken, clientInfo);

        _tokenRegistry.Verify(
            registry => registry.TrySetStatusAsync(TestTenant.Matched, OldTokenId, JsonWebTokenStatus.Used, It.IsAny<DateTimeOffset>()),
            Times.Once());
    }

    [Theory]
    [InlineData(ClientAuthenticationMethods.TlsClientAuth, false, true, false, false)]
    [InlineData(ClientAuthenticationMethods.TlsClientAuth, false, false, true, false)]
    [InlineData(ClientAuthenticationMethods.PrivateKeyJwt, true, true, false, false)]
    [InlineData(ClientAuthenticationMethods.PrivateKeyJwt, true, false, true, false)]
    [InlineData(ClientAuthenticationMethods.PrivateKeyJwt, false, false, false, true)]
    public async Task TrySpend_ByDefault_RotatesAClientWhoseAccessTokensCanArriveUnbound(
        string tokenEndpointAuthMethod,
        bool requireDPoP,
        bool pushDelivery,
        bool accessTokenFromTheAuthorizationEndpoint,
        bool optionalCertificateBinding)
    {
        var clientInfo = CreateClientInfo(refreshTokenOptions: new RefreshTokenOptions
        {
            AbsoluteExpiresIn = TimeSpan.FromHours(8),
        });
        clientInfo.TokenEndpointAuthMethod = tokenEndpointAuthMethod;
        clientInfo.RequireDPoP = requireDPoP;
        clientInfo.TlsClientCertificateBoundAccessTokens = optionalCertificateBinding;
        if (pushDelivery)
            clientInfo.BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Push;
        if (accessTokenFromTheAuthorizationEndpoint)
            clientInfo.AllowedResponseTypes = [[ResponseTypes.Code], [ResponseTypes.Code, ResponseTypes.Token]];

        var oldToken = new JsonWebToken
        {
            Payload =
            {
                JwtId = OldTokenId,
                IssuedAt = _currentTime.AddHours(-1),
                ExpiresAt = _currentTime.AddHours(7),
            },
        };

        _tokenRegistry
            .Setup(r => r.TrySetStatusAsync(TestTenant.Matched, OldTokenId, JsonWebTokenStatus.Used, It.IsAny<DateTimeOffset>()))
            .ReturnsAsync(true);

        await _service.TrySpendAsync(SingleIssuer.Tenant, oldToken, clientInfo);

        _tokenRegistry.Verify(
            registry => registry.TrySetStatusAsync(TestTenant.Matched, OldTokenId, JsonWebTokenStatus.Used, It.IsAny<DateTimeOffset>()),
            Times.Once());
    }

    [Theory]
    [InlineData(ClientAuthenticationMethods.TlsClientAuth, RefreshTokenReusePolicy.Rotate, true)]
    [InlineData(ClientAuthenticationMethods.ClientSecretBasic, RefreshTokenReusePolicy.Reuse, false)]
    public async Task TrySpend_WithAnExplicitPolicy_FollowsIt(
        string tokenEndpointAuthMethod,
        RefreshTokenReusePolicy reusePolicy,
        bool supersedesTheOldToken)
    {
        var clientInfo = CreateClientInfo(refreshTokenOptions: new RefreshTokenOptions
        {
            ReusePolicy = reusePolicy,
            AbsoluteExpiresIn = TimeSpan.FromHours(8),
        });
        clientInfo.TokenEndpointAuthMethod = tokenEndpointAuthMethod;
        var oldToken = new JsonWebToken
        {
            Payload =
            {
                JwtId = OldTokenId,
                IssuedAt = _currentTime.AddHours(-1),
                ExpiresAt = _currentTime.AddHours(7),
            },
        };

        _tokenRegistry
            .Setup(r => r.TrySetStatusAsync(TestTenant.Matched, OldTokenId, JsonWebTokenStatus.Used, It.IsAny<DateTimeOffset>()))
            .ReturnsAsync(true);

        await _service.TrySpendAsync(SingleIssuer.Tenant, oldToken, clientInfo);

        _tokenRegistry.Verify(
            registry => registry.TrySetStatusAsync(TestTenant.Matched, OldTokenId, JsonWebTokenStatus.Used, It.IsAny<DateTimeOffset>()),
            supersedesTheOldToken ? Times.Once() : Times.Never());
        _tokenRegistry.Verify(
            registry => registry.TrySetStatusAsync(It.IsAny<TenantDefinition>(), OldTokenId, JsonWebTokenStatus.Used, It.IsAny<DateTimeOffset>()),
            supersedesTheOldToken ? Times.Once() : Times.Never());
    }

    // RFC 9700 section 2.2.2, over the client's own policy and profile.
    [Theory]
    [InlineData(RefreshTokenReusePolicy.Reuse, false, false, true)]
    [InlineData(RefreshTokenReusePolicy.Reuse, true, true, false)]
    [InlineData(RefreshTokenReusePolicy.Reuse, true, false, true)]
    [InlineData(RefreshTokenReusePolicy.Reuse, false, true, false)]
    [InlineData(RefreshTokenReusePolicy.WhenSenderConstrained, false, false, true)]
    [InlineData(RefreshTokenReusePolicy.Rotate, true, true, true)]
    public async Task TrySpend_OfAPublicClient_RotatesUnlessTheTokenIsBoundToADPoPKey(
        RefreshTokenReusePolicy reusePolicy,
        bool requireDPoP,
        bool tokenBoundToADPoPKey,
        bool supersedesTheOldToken)
    {
        var clientInfo = CreateClientInfo(refreshTokenOptions: new RefreshTokenOptions
        {
            ReusePolicy = reusePolicy,
            AbsoluteExpiresIn = TimeSpan.FromHours(8),
        });
        clientInfo.TokenEndpointAuthMethod = ClientAuthenticationMethods.None;
        clientInfo.RequireDPoP = requireDPoP;
        var oldToken = new JsonWebToken
        {
            Payload =
            {
                JwtId = OldTokenId,
                IssuedAt = _currentTime.AddHours(-1),
                ExpiresAt = _currentTime.AddHours(7),
            },
        };
        if (tokenBoundToADPoPKey)
            oldToken.Payload.Confirmation = new JsonWebTokenConfirmation { JwkThumbprint = "the-dpop-key-thumbprint" };

        _tokenRegistry
            .Setup(r => r.TrySetStatusAsync(TestTenant.Matched, OldTokenId, JsonWebTokenStatus.Used, It.IsAny<DateTimeOffset>()))
            .ReturnsAsync(true);

        await _service.TrySpendAsync(SingleIssuer.Tenant, oldToken, clientInfo);

        _tokenRegistry.Verify(
            registry => registry.TrySetStatusAsync(It.IsAny<TenantDefinition>(), OldTokenId, JsonWebTokenStatus.Used, It.IsAny<DateTimeOffset>()),
            supersedesTheOldToken ? Times.Once() : Times.Never());
    }

    [Fact]
    public async Task TrySpend_WithAnUndefinedPolicy_Throws()
    {
        var clientInfo = CreateClientInfo(refreshTokenOptions: new RefreshTokenOptions
        {
            ReusePolicy = (RefreshTokenReusePolicy)42,
            AbsoluteExpiresIn = TimeSpan.FromHours(8),
        });
        var oldToken = new JsonWebToken
        {
            Payload =
            {
                JwtId = OldTokenId,
                IssuedAt = _currentTime.AddHours(-1),
                ExpiresAt = _currentTime.AddHours(7),
            },
        };

        await Assert.ThrowsAsync<InvalidOperationException>(() => _service.TrySpendAsync(SingleIssuer.Tenant, oldToken, clientInfo));
    }

    [Fact]
    public async Task TrySpend_WhenAnotherRequestSpentTheToken_RevokesTheGrantAndRefuses()
    {
        var clientInfo = CreateClientInfo(refreshTokenOptions: new RefreshTokenOptions
        {
            ReusePolicy = RefreshTokenReusePolicy.Rotate,
            AbsoluteExpiresIn = TimeSpan.FromHours(8),
        });
        var oldToken = new JsonWebToken
        {
            Payload =
            {
                JwtId = OldTokenId,
                GrantId = GrantId,
                IssuedAt = _currentTime.AddHours(-1),
                ExpiresAt = _currentTime.AddHours(7),
            },
        };

        _tokenRegistry
            .Setup(r => r.TrySetStatusAsync(TestTenant.Matched, OldTokenId, JsonWebTokenStatus.Used, It.IsAny<DateTimeOffset>()))
            .ReturnsAsync(false);
        _tokenRegistry
            .Setup(r => r.SetStatusAsync(TestTenant.Matched, GrantId, JsonWebTokenStatus.Revoked, It.IsAny<DateTimeOffset>()))
            .Returns(Task.CompletedTask);

        Assert.False(await _service.TrySpendAsync(SingleIssuer.Tenant, oldToken, clientInfo));

        _tokenRegistry.Verify(
            r => r.SetStatusAsync(TestTenant.Matched, GrantId, JsonWebTokenStatus.Revoked, It.IsAny<DateTimeOffset>()),
            Times.Once);
    }

    [Fact]
    public async Task APairwiseDelegatedRefreshToken_SealsEveryActor_AndOpensThemBack()
    {
        var converter = new SubjectTypeConverter(
            new PairwiseSubjectSettings { Salt = Convert.ToBase64String(new byte[32]) });
        var tokenIdGenerator = new Mock<ITokenIdGenerator>();
        tokenIdGenerator.Setup(g => g.GenerateTokenId()).Returns(TokenId);
        _jwtFormatter
            .Setup(f => f.FormatAsync(TestTenant.Matched, It.IsAny<JsonWebToken>(), It.IsAny<ClientInfo?>(), It.IsAny<ServiceJwtEncryption>()))
            .ReturnsAsync(EncodedToken);
        var service = new RefreshTokenService(
            new FakeTimeProvider(_currentTime),
            tokenIdGenerator.Object,
            _jwtFormatter.Object,
            _tokenRegistry.Object,
            new GrantRevocation(_tokenRegistry.Object),
            new FixedSubjectTypeConverter(converter),
            Options.Create(new OidcOptions()),
            SingleIssuer.LicensedCatalog);
        var client = CreateClientInfo();
        client.SubjectType = SubjectTypes.Pairwise;
        client.SectorIdentifier = "sector.example.com";
        var actor = new JsonObject
        {
            [IanaClaimTypes.Sub] = "current-actor",
            [IanaClaimTypes.Act] = new JsonObject { [IanaClaimTypes.Sub] = "prior-actor" },
        };
        var authContext = CreateAuthorizationContext() with { Actor = actor };
        var authSession = CreateAuthSession() with { AuthenticationTime = _currentTime.AddMinutes(-5) };

        var issued = await service.CreateRefreshTokenAsync(SingleIssuer.Tenant, authSession, authContext, client, null, GrantId);

        Assert.NotNull(issued);
        var act = Assert.IsType<JsonObject>(issued.Token.Payload.Json[IanaClaimTypes.Act]);
        Assert.Equal(converter.Convert("current-actor", client), act[IanaClaimTypes.Sub]!.GetValue<string>());
        Assert.Equal(
            converter.Convert("prior-actor", client),
            act[IanaClaimTypes.Act]![IanaClaimTypes.Sub]!.GetValue<string>());

        var redeemed = await service.AuthorizeByRefreshTokenAsync(SingleIssuer.Tenant, issued.Token, client);

        Assert.True(redeemed.TryGetSuccess(out var grant));
        Assert.Equal(UserId, grant.AuthSession.Subject);
        Assert.True(JsonNode.DeepEquals(actor, grant.Context.Actor));
    }


    // RFC 9068 section 4: a resource server checking the audience refuses this token.
    [Fact]
    public async Task CreateRefreshToken_ForAResourceGrant_NamesTheIssuer_AndKeepsTheResourcesInTheServersClaim()
    {
        var authContext = CreateAuthorizationContext() with { Resources = [ApiResource, OtherApiResource] };
        _jwtFormatter
            .Setup(f => f.FormatAsync(TestTenant.Matched, It.IsAny<JsonWebToken>(), It.IsAny<ClientInfo?>(), It.IsAny<ServiceJwtEncryption>()))
            .ReturnsAsync(EncodedToken);

        var issued = await _service.CreateRefreshTokenAsync(
            SingleIssuer.Tenant, CreateAuthSession(), authContext, CreateClientInfo(), null, GrantId);

        Assert.NotNull(issued);
        Assert.Equal([Issuer], issued.Token.Payload.Audiences);
        Assert.Equal(
            [ApiResource.OriginalString, OtherApiResource.OriginalString],
            issued.Token.Payload.Json.GetArrayOfStringsOrNull(RefreshTokenResources.ClaimType));
    }

    [Fact]
    public async Task CreateRefreshToken_ForAGrantNamingNoResource_StatesAnEmptyList()
    {
        _jwtFormatter
            .Setup(f => f.FormatAsync(TestTenant.Matched, It.IsAny<JsonWebToken>(), It.IsAny<ClientInfo?>(), It.IsAny<ServiceJwtEncryption>()))
            .ReturnsAsync(EncodedToken);

        var issued = await _service.CreateRefreshTokenAsync(
            SingleIssuer.Tenant, CreateAuthSession(), CreateAuthorizationContext(), CreateClientInfo(), null, GrantId);

        Assert.NotNull(issued);
        Assert.Equal([Issuer], issued.Token.Payload.Audiences);
        Assert.IsType<JsonArray>(issued.Token.Payload.Json[RefreshTokenResources.ClaimType]);
        Assert.Empty(issued.Token.Payload.Json.GetArrayOfStringsOrNull(RefreshTokenResources.ClaimType)!);
    }

    // Refresh tokens issued by 3.0 carry their resources in the audience only.
    [Theory]
    [InlineData(new[] { "https://api.example.com" }, null, new[] { "https://api.example.com" })]
    [InlineData(new string[0], null, null)]
    [InlineData(new string[0], new[] { "https://api.example.com" }, new[] { "https://api.example.com" })]
    [InlineData(new string[0], new string[0], null)]
    [InlineData(new[] { "https://api.example.com" }, new string[0], null)]
    [InlineData(new string[0], new[] { "not-a-uri", "https://api.example.com" }, new[] { "https://api.example.com" })]
    public async Task AuthorizeByRefreshToken_ReadsTheResourcesFromTheServersClaim_ElseFromTheAudience(
        string[] audienceResources,
        string[]? claimed,
        string[]? expected)
    {
        var refreshToken = new JsonWebToken
        {
            Payload =
            {
                Subject = UserId,
                SessionId = SessionId,
                AuthenticationTime = _currentTime.AddMinutes(-30),
                IdentityProvider = "local",
                Issuer = Issuer,
                Audiences = audienceResources is { Length: > 0 } ? audienceResources : [Issuer],
                ClientId = ClientId,
                Scope = [Scopes.OpenId],
                GrantId = GrantId,
            },
        };
        if (claimed is not null)
        {
            refreshToken.Payload.Json[RefreshTokenResources.ClaimType] =
                new JsonArray([.. claimed.Select(value => (JsonNode?)JsonValue.Create(value))]);
        }

        var result = await _service.AuthorizeByRefreshTokenAsync(SingleIssuer.Tenant, refreshToken, CreateClientInfo());

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.Equal(expected?.Select(value => new Uri(value)).ToArray(), grant.Context.Resources);
    }

    [Fact]
    public async Task ARefreshTokenOfAResourceGrant_IsReadBackToTheSameResources()
    {
        var authContext = CreateAuthorizationContext() with { Resources = [ApiResource, OtherApiResource] };
        _jwtFormatter
            .Setup(f => f.FormatAsync(TestTenant.Matched, It.IsAny<JsonWebToken>(), It.IsAny<ClientInfo?>(), It.IsAny<ServiceJwtEncryption>()))
            .ReturnsAsync(EncodedToken);
        var issued = await _service.CreateRefreshTokenAsync(
            SingleIssuer.Tenant, CreateAuthSession(), authContext, CreateClientInfo(), null, GrantId);

        var result = await _service.AuthorizeByRefreshTokenAsync(SingleIssuer.Tenant, issued!.Token, CreateClientInfo());

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.Equal([ApiResource, OtherApiResource], grant.Context.Resources!);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task TheAudiencesOfAGrant_AreKeptInItsRefreshToken(bool namesAudiences)
    {
        string[]? audiences = namesAudiences ? ["billing", "ledger"] : null;
        var authContext = CreateAuthorizationContext() with { Audiences = audiences };
        _jwtFormatter
            .Setup(f => f.FormatAsync(TestTenant.Matched, It.IsAny<JsonWebToken>(), It.IsAny<ClientInfo?>(), It.IsAny<ServiceJwtEncryption>()))
            .ReturnsAsync(EncodedToken);
        var issued = await _service.CreateRefreshTokenAsync(
            SingleIssuer.Tenant, CreateAuthSession(), authContext, CreateClientInfo(), null, GrantId);

        var result = await _service.AuthorizeByRefreshTokenAsync(SingleIssuer.Tenant, issued!.Token, CreateClientInfo());

        Assert.Equal([Issuer], issued.Token.Payload.Audiences);
        Assert.Equal(audiences is not null, issued.Token.Payload.Json.ContainsKey(RefreshTokenResources.AudiencesClaimType));
        Assert.True(result.TryGetSuccess(out var grant));
        Assert.Equal(audiences, grant.Context.Audiences);
    }

    private static readonly Uri ApiResource = new("https://api.example.com");
    private static readonly Uri OtherApiResource = new("https://other.example.com/mcp");

    private static AuthSession CreateAuthSession() => new(
        Subject: UserId,
        SessionId: SessionId,
        AuthenticationTime: TimeProvider.System.GetUtcNow().AddMinutes(-5),
        IdentityProvider: "test");

    private static AuthorizationContext CreateAuthorizationContext() => new(
        clientId: ClientId,
        scope: [Scopes.OpenId, Scopes.OfflineAccess],
        requestedClaims: null);

    private static ClientInfo CreateClientInfo(RefreshTokenOptions? refreshTokenOptions = null) => new(ClientId)
    {
        RefreshToken = refreshTokenOptions ?? new RefreshTokenOptions
        {
            AbsoluteExpiresIn = TimeSpan.FromHours(8),
            SlidingExpiresIn = TimeSpan.FromHours(1),
            ReusePolicy = RefreshTokenReusePolicy.Reuse,
        }
    };

    [Theory]
    [InlineData(ClientSecurityProfile.None, true)]
    [InlineData(ClientSecurityProfile.Fapi2, false)]
    public async Task TheTenantsDefaultProfile_DecidesWhetherATokenIsRotated(ClientSecurityProfile tenantDefault, bool rotated)
    {
        var clientInfo = CreateClientInfo(refreshTokenOptions: new RefreshTokenOptions
        {
            AbsoluteExpiresIn = TimeSpan.FromHours(8),
        });
        var oldToken = new JsonWebToken
        {
            Payload = { JwtId = OldTokenId, IssuedAt = _currentTime.AddHours(-1), ExpiresAt = _currentTime.AddHours(7) },
        };
        _tokenRegistry
            .Setup(r => r.TrySetStatusAsync(It.IsAny<TenantDefinition>(), OldTokenId, JsonWebTokenStatus.Used, It.IsAny<DateTimeOffset>()))
            .ReturnsAsync(true);

        await _service.TrySpendAsync(new TestIssuer { DefaultSecurityProfile = tenantDefault }.ToTenant(), oldToken, clientInfo);

        _tokenRegistry.Verify(
            r => r.TrySetStatusAsync(It.IsAny<TenantDefinition>(), OldTokenId, JsonWebTokenStatus.Used, It.IsAny<DateTimeOffset>()),
            rotated ? Times.Once() : Times.Never());
    }
}
