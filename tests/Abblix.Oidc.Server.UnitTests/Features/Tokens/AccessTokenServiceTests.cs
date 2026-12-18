// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Microsoft.Extensions.Logging.Abstractions;
using System;
using System.Linq;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.PairwiseIdentifiers;
using Abblix.Oidc.Server.Features.RandomGenerators;
using Abblix.Oidc.Server.Features.Tokens;
using System.Collections.Generic;
using Abblix.Oidc.Server.Features.ResourceIndicators;
using Abblix.Oidc.Server.Features.Tokens.Formatters;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Moq;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Xunit;
using Abblix.Oidc.Server.Features.MultiTenancy;

namespace Abblix.Oidc.Server.UnitTests.Features.Tokens;

public class AccessTokenServiceTests
{
    private static readonly string Issuer = TestConstants.DefaultIssuer.OriginalString;
    private const string ClientId = "test_client_123";
    private const string UserId = "user_456";
    private const string SessionId = "session_789";
    private const string TokenId = "token_abc123";
    private const string EncodedToken = "eyJhbGciOiJSUzI1NiIsInR5cCI6ImF0K2p3dCJ9.eyJzdWIiOiJ1c2VyXzQ1NiJ9.signature";

    private readonly Mock<IAuthServiceJwtFormatter> _jwtFormatter;
    private readonly AccessTokenService _service;
    private readonly DateTimeOffset _currentTime = new(2024, 1, 15, 12, 0, 0, TimeSpan.Zero);

    public AccessTokenServiceTests()
    {
        var timeProvider = new FakeTimeProvider(_currentTime);

        var tokenIdGenerator = new Mock<ITokenIdGenerator>(MockBehavior.Strict);
        tokenIdGenerator.Setup(g => g.GenerateTokenId()).Returns(TokenId);

        _jwtFormatter = new Mock<IAuthServiceJwtFormatter>(MockBehavior.Strict);

        _service = new AccessTokenService(
            timeProvider,
            tokenIdGenerator.Object,
            _jwtFormatter.Object,
            new FixedSubjectTypeConverter(new SubjectTypeConverter()),
            Options.Create(new OidcOptions()),
            SingleIssuer.LicensedCatalog,
            new AudienceKeyResolver(NoResources, NoResourceKeys, Encrypting()),
            ScopeClaims.Of(),
            NullLogger<AccessTokenService>.Instance);
    }

    private static IResourceManager NoResources => Mock.Of<IResourceManager>();

    private static IResourceKeysProvider NoResourceKeys => Mock.Of<IResourceKeysProvider>();

    // Every resource server the token reaches reads it, so the email goes only to a client granted it.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task CreateAccessToken_CarriesTheSessionEmailOnlyUnderTheEmailScope(bool emailGranted)
    {
        var authSession = CreateAuthSession() with { Email = "user@example.com", EmailVerified = true };
        string[] scopes = emailGranted ? [Scopes.OpenId, Scopes.Email] : [Scopes.OpenId, Scopes.Profile];
        var authContext = new AuthorizationContext(ClientId, scopes, null);

        JsonWebToken? capturedToken = null;
        _jwtFormatter
            .Setup(f => f.FormatAsync(TestTenant.Matched, It.IsAny<JsonWebToken>(), It.IsAny<ClientInfo?>(), It.IsAny<ServiceJwtEncryption>()))
            .Callback<TenantDefinition, JsonWebToken, ClientInfo?, ServiceJwtEncryption>((_, jwt, _, _) => capturedToken = jwt)
            .ReturnsAsync(EncodedToken);

        await _service.CreateAccessTokenAsync(SingleIssuer.Tenant, authSession, authContext, CreateClientInfo(), grantId: null, null);

        Assert.NotNull(capturedToken);
        Assert.Equal(emailGranted ? "user@example.com" : null, capturedToken.Payload.Email);
        Assert.Equal(emailGranted ? true : null, capturedToken.Payload.EmailVerified);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task CreateAccessToken_CarriesTheSessionEmailWhenTheClaimIsGrantedOtherwise(bool byHostScope)
    {
        const string contactScope = "contact";
        var tokenIdGenerator = new Mock<ITokenIdGenerator>();
        tokenIdGenerator.Setup(generator => generator.GenerateTokenId()).Returns(TokenId);
        var service = new AccessTokenService(
            new FakeTimeProvider(_currentTime),
            tokenIdGenerator.Object,
            _jwtFormatter.Object,
            new FixedSubjectTypeConverter(new SubjectTypeConverter()),
            Options.Create(new OidcOptions()),
            SingleIssuer.LicensedCatalog,
            new AudienceKeyResolver(NoResources, NoResourceKeys, Encrypting()),
            ScopeClaims.Of(),
            NullLogger<AccessTokenService>.Instance);
        var tenant = new TestIssuer { Scopes = [new ScopeDefinition(contactScope, IanaClaimTypes.Email)] }.ToTenant();
        var authSession = CreateAuthSession() with { Email = "user@example.com", EmailVerified = true };
        var authContext = byHostScope
            ? new AuthorizationContext(ClientId, [Scopes.OpenId, contactScope], null)
            : new AuthorizationContext(
                ClientId,
                [Scopes.OpenId],
                new RequestedClaims { UserInfo = new() { [IanaClaimTypes.Email] = new RequestedClaimDetails() } });

        JsonWebToken? capturedToken = null;
        _jwtFormatter
            .Setup(f => f.FormatAsync(TestTenant.Matched, It.IsAny<JsonWebToken>(), It.IsAny<ClientInfo?>(), It.IsAny<ServiceJwtEncryption>()))
            .Callback<TenantDefinition, JsonWebToken, ClientInfo?, ServiceJwtEncryption>((_, jwt, _, _) => capturedToken = jwt)
            .ReturnsAsync(EncodedToken);

        await service.CreateAccessTokenAsync(tenant, authSession, authContext, CreateClientInfo(), grantId: null, null);

        Assert.NotNull(capturedToken);
        Assert.Equal("user@example.com", capturedToken.Payload.Email);
        Assert.True(capturedToken.Payload.EmailVerified);
    }

    // RFC 8707 section 2.2 downscopes to the resource; the default one is applied first, or its scope is lost.
    [Fact]
    public async Task CreateAccessToken_KeepsTheScopeOfTheDefaultResource()
    {
        var orders = new Uri("https://api.example.com/orders");
        var tenant = new TestIssuer
        {
            Resources = [new ResourceDefinition(orders, new ScopeDefinition("orders.read"))],
            DefaultResourceIndicator = orders,
        }.ToTenant();
        var authContext = new AuthorizationContext(ClientId, [Scopes.OpenId, "orders.read"], null);

        JsonWebToken? capturedToken = null;
        _jwtFormatter
            .Setup(f => f.FormatAsync(TestTenant.Matched, It.IsAny<JsonWebToken>(), It.IsAny<ClientInfo?>(), It.IsAny<ServiceJwtEncryption>()))
            .Callback<TenantDefinition, JsonWebToken, ClientInfo?, ServiceJwtEncryption>((_, jwt, _, _) => capturedToken = jwt)
            .ReturnsAsync(EncodedToken);

        await _service.CreateAccessTokenAsync(tenant, CreateAuthSession(), authContext, CreateClientInfo(), grantId: null, null);

        Assert.Equal([Scopes.OpenId, "orders.read"], capturedToken!.Payload.Scope);
    }

    [Fact]
    public async Task CreateAccessToken_ReleasesTheSessionEmailByTheNarrowedScope()
    {
        const string contactScope = "contact";
        var orders = new Uri("https://api.example.com/orders");
        var payments = new Uri("https://api.example.com/payments");
        var tenant = new TestIssuer
        {
            Scopes = [new ScopeDefinition(contactScope, IanaClaimTypes.Email)],
            Resources =
            [
                new ResourceDefinition(orders, new ScopeDefinition(contactScope)),
                new ResourceDefinition(payments, new ScopeDefinition("payments.read")),
            ],
        }.ToTenant();
        var authSession = CreateAuthSession() with { Email = "user@example.com", EmailVerified = true };
        var authContext = new AuthorizationContext(ClientId, [Scopes.OpenId, contactScope], null, [payments]);

        JsonWebToken? capturedToken = null;
        _jwtFormatter
            .Setup(f => f.FormatAsync(TestTenant.Matched, It.IsAny<JsonWebToken>(), It.IsAny<ClientInfo?>(), It.IsAny<ServiceJwtEncryption>()))
            .Callback<TenantDefinition, JsonWebToken, ClientInfo?, ServiceJwtEncryption>((_, jwt, _, _) => capturedToken = jwt)
            .ReturnsAsync(EncodedToken);

        await _service.CreateAccessTokenAsync(tenant, authSession, authContext, CreateClientInfo(), grantId: null, null);

        Assert.Null(capturedToken!.Payload.Email);
    }

    [Fact]
    public async Task CreateAccessToken_LeavesOutTheSessionEmailNamedForTheIdTokenAlone()
    {
        var authSession = CreateAuthSession() with { Email = "user@example.com", EmailVerified = true };
        var authContext = new AuthorizationContext(
            ClientId,
            [Scopes.OpenId],
            new RequestedClaims { IdToken = new() { [IanaClaimTypes.Email] = new RequestedClaimDetails() } });

        JsonWebToken? capturedToken = null;
        _jwtFormatter
            .Setup(f => f.FormatAsync(TestTenant.Matched, It.IsAny<JsonWebToken>(), It.IsAny<ClientInfo?>(), It.IsAny<ServiceJwtEncryption>()))
            .Callback<TenantDefinition, JsonWebToken, ClientInfo?, ServiceJwtEncryption>((_, jwt, _, _) => capturedToken = jwt)
            .ReturnsAsync(EncodedToken);

        await _service.CreateAccessTokenAsync(SingleIssuer.Tenant, authSession, authContext, CreateClientInfo(), grantId: null, null);

        Assert.NotNull(capturedToken);
        Assert.Null(capturedToken.Payload.Email);
        Assert.Null(capturedToken.Payload.EmailVerified);
    }

    [Fact]
    public async Task CreateAccessToken_ShouldSetCorrectJwtHeader()
    {
        var authSession = CreateAuthSession();
        var authContext = CreateAuthorizationContext();
        var clientInfo = CreateClientInfo();

        JsonWebToken? capturedToken = null;
        _jwtFormatter
            .Setup(f => f.FormatAsync(TestTenant.Matched, It.IsAny<JsonWebToken>(), It.IsAny<ClientInfo?>(), It.IsAny<ServiceJwtEncryption>()))
            .Callback<TenantDefinition, JsonWebToken, ClientInfo?, ServiceJwtEncryption>((_, jwt, _, _) => capturedToken = jwt)
            .ReturnsAsync(EncodedToken);

        await _service.CreateAccessTokenAsync(SingleIssuer.Tenant, authSession, authContext, clientInfo, grantId: null, null);

        Assert.NotNull(capturedToken);
        Assert.Equal(JsonWebTokenTypes.AccessToken, capturedToken.Header.Type);
        Assert.Equal(SigningAlgorithms.RS256, capturedToken.Header.Algorithm);
    }

    [Fact]
    public async Task CreateAccessToken_ShouldSetCorrectTimestampsAndMetadata()
    {
        var authSession = CreateAuthSession();
        var authContext = CreateAuthorizationContext();
        var clientInfo = CreateClientInfo(accessTokenExpiresIn: TimeSpan.FromMinutes(30));

        JsonWebToken? capturedToken = null;
        _jwtFormatter
            .Setup(f => f.FormatAsync(TestTenant.Matched, It.IsAny<JsonWebToken>(), It.IsAny<ClientInfo?>(), It.IsAny<ServiceJwtEncryption>()))
            .Callback<TenantDefinition, JsonWebToken, ClientInfo?, ServiceJwtEncryption>((_, jwt, _, _) => capturedToken = jwt)
            .ReturnsAsync(EncodedToken);

        await _service.CreateAccessTokenAsync(SingleIssuer.Tenant, authSession, authContext, clientInfo, grantId: null, null);

        Assert.NotNull(capturedToken);
        Assert.Equal(_currentTime, capturedToken.Payload.IssuedAt);
        Assert.Equal(_currentTime, capturedToken.Payload.NotBefore);
        Assert.Equal(_currentTime.AddMinutes(30), capturedToken.Payload.ExpiresAt);
        Assert.Equal(Issuer, capturedToken.Payload.Issuer);
        Assert.Equal(TokenId, capturedToken.Payload.JwtId);
    }

    [Theory]
    [InlineData("grant_family_1")]
    [InlineData(null)]
    public async Task CreateAccessToken_CarriesTheFamilyItIsGiven(string? grantId)
    {
        JsonWebToken? capturedToken = null;
        _jwtFormatter
            .Setup(f => f.FormatAsync(TestTenant.Matched, It.IsAny<JsonWebToken>(), It.IsAny<ClientInfo?>(), It.IsAny<ServiceJwtEncryption>()))
            .Callback<TenantDefinition, JsonWebToken, ClientInfo?, ServiceJwtEncryption>((_, jwt, _, _) => capturedToken = jwt)
            .ReturnsAsync(EncodedToken);

        await _service.CreateAccessTokenAsync(
            SingleIssuer.Tenant,
            CreateAuthSession(), CreateAuthorizationContext(), CreateClientInfo(), grantId, null);

        Assert.NotNull(capturedToken);
        Assert.Equal(grantId, capturedToken.Payload.GrantId);
        Assert.Equal(grantId is not null, capturedToken.Payload.Json.ContainsKey(OidcClaimTypes.GrantId));
    }

    [Fact]
    public async Task CreateAccessToken_ShouldApplyAuthSessionClaims()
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

        await _service.CreateAccessTokenAsync(SingleIssuer.Tenant, authSession, authContext, clientInfo, grantId: null, null);

        Assert.NotNull(capturedToken);
        Assert.Equal(UserId, capturedToken.Payload.Subject);
        Assert.Equal(SessionId, capturedToken.Payload.SessionId);
        Assert.Equal(authTime, capturedToken.Payload.AuthenticationTime);
        Assert.Equal("google", capturedToken.Payload.IdentityProvider);
    }

    [Fact]
    public async Task CreateAccessToken_ShouldApplyAuthorizationContextClaims()
    {
        var authSession = CreateAuthSession();
        var scopes = new[] { Scopes.OpenId, Scopes.Profile, Scopes.Email };
        var resources = new[] { new Uri("https://api.example.com"), new Uri("https://api2.example.com") };
        var authContext = new AuthorizationContext(ClientId, scopes, null)
        {
            Resources = resources
        };
        var clientInfo = CreateClientInfo();

        JsonWebToken? capturedToken = null;
        _jwtFormatter
            .Setup(f => f.FormatAsync(TestTenant.Matched, It.IsAny<JsonWebToken>(), It.IsAny<ClientInfo?>(), It.IsAny<ServiceJwtEncryption>()))
            .Callback<TenantDefinition, JsonWebToken, ClientInfo?, ServiceJwtEncryption>((_, jwt, _, _) => capturedToken = jwt)
            .ReturnsAsync(EncodedToken);

        await _service.CreateAccessTokenAsync(SingleIssuer.Tenant, authSession, authContext, clientInfo, grantId: null, null);

        Assert.NotNull(capturedToken);
        Assert.Equal(ClientId, capturedToken.Payload.ClientId);
        Assert.Equal(scopes, capturedToken.Payload.Scope);
        Assert.Equal(["https://api.example.com", "https://api2.example.com"], capturedToken.Payload.Audiences);
    }

    // RFC 9068 section 4: a resource server rejects an audience not naming it, so the stand-in
    // for an unstated resource is this server, reached through UserInfo and introspection.
    [Fact]
    public async Task CreateAccessToken_WithoutResources_ShouldUseIssuerAsAudience()
    {
        var authSession = CreateAuthSession();
        var authContext = new AuthorizationContext(ClientId, [Scopes.OpenId], null);
        var clientInfo = CreateClientInfo();

        JsonWebToken? capturedToken = null;
        _jwtFormatter
            .Setup(f => f.FormatAsync(TestTenant.Matched, It.IsAny<JsonWebToken>(), It.IsAny<ClientInfo?>(), It.IsAny<ServiceJwtEncryption>()))
            .Callback<TenantDefinition, JsonWebToken, ClientInfo?, ServiceJwtEncryption>((_, jwt, _, _) => capturedToken = jwt)
            .ReturnsAsync(EncodedToken);

        await _service.CreateAccessTokenAsync(SingleIssuer.Tenant, authSession, authContext, clientInfo, grantId: null, null);

        Assert.NotNull(capturedToken);
        Assert.Equal([Issuer], capturedToken.Payload.Audiences);
    }

    [Fact]
    public async Task CreateAccessToken_ShouldIncludeAdditionalClaims()
    {
        var authSession = new AuthSession(
            Subject: UserId,
            SessionId: SessionId,
            AuthenticationTime: _currentTime.AddMinutes(-10),
            IdentityProvider: "local")
        {
            AdditionalClaims = new JsonObject
            {
                ["department"] = "Engineering",
                ["employee_id"] = "EMP123",
                ["roles"] = new JsonArray("admin", "developer")
            }
        };

        var authContext = CreateAuthorizationContext();
        var clientInfo = CreateClientInfo();

        JsonWebToken? capturedToken = null;
        _jwtFormatter
            .Setup(f => f.FormatAsync(TestTenant.Matched, It.IsAny<JsonWebToken>(), It.IsAny<ClientInfo?>(), It.IsAny<ServiceJwtEncryption>()))
            .Callback<TenantDefinition, JsonWebToken, ClientInfo?, ServiceJwtEncryption>((_, jwt, _, _) => capturedToken = jwt)
            .ReturnsAsync(EncodedToken);

        await _service.CreateAccessTokenAsync(SingleIssuer.Tenant, authSession, authContext, clientInfo, grantId: null, null);

        Assert.NotNull(capturedToken);
        Assert.Equal("Engineering", capturedToken.Payload["department"]?.GetValue<string>());
        Assert.Equal("EMP123", capturedToken.Payload["employee_id"]?.GetValue<string>());
        var roles = capturedToken.Payload["roles"]?.AsArray();
        Assert.NotNull(roles);
        Assert.Equal(2, roles.Count);
        Assert.Equal("admin", roles[0]?.GetValue<string>());
        Assert.Equal("developer", roles[1]?.GetValue<string>());
    }

    [Fact]
    public async Task CreateAccessToken_ShouldReturnEncodedToken()
    {
        var authSession = CreateAuthSession();
        var authContext = CreateAuthorizationContext();
        var clientInfo = CreateClientInfo();

        _jwtFormatter
            .Setup(f => f.FormatAsync(TestTenant.Matched, It.IsAny<JsonWebToken>(), It.IsAny<ClientInfo?>(), It.IsAny<ServiceJwtEncryption>()))
            .ReturnsAsync(EncodedToken);

        var result = await _service.CreateAccessTokenAsync(SingleIssuer.Tenant, authSession, authContext, clientInfo, grantId: null, null);

        Assert.NotNull(result);
        Assert.NotNull(result.Token);
        Assert.Equal(EncodedToken, result.EncodedJwt);
    }

    [Fact]
    public async Task AuthenticateByAccessToken_ShouldReconstructAuthSession()
    {
        var authTime = _currentTime.AddMinutes(-5);
        var jwt = new JsonWebToken
        {
            Payload =
            {
                Subject = UserId,
                SessionId = SessionId,
                AuthenticationTime = authTime,
                IdentityProvider = "local",
                ClientId = ClientId,
                Scope = [Scopes.OpenId],
                Email = "user@example.com",
                EmailVerified = true
            }
        };

        var (authSession, _) = (await _service.AuthenticateByAccessTokenAsync(SingleIssuer.Tenant, jwt, CreateClientInfo())).GetSuccess();

        Assert.Equal(UserId, authSession.Subject);
        Assert.Equal(SessionId, authSession.SessionId);
        Assert.Equal(authTime, authSession.AuthenticationTime);
        Assert.Equal("local", authSession.IdentityProvider);
        Assert.Equal("user@example.com", authSession.Email);
        Assert.True(authSession.EmailVerified);
    }

    [Fact]
    public async Task AuthenticateByAccessToken_ShouldReconstructAuthorizationContext()
    {
        var scopes = new[] { Scopes.OpenId, Scopes.Profile };
        var jwt = new JsonWebToken
        {
            Payload =
            {
                Subject = UserId,
                SessionId = SessionId,
                AuthenticationTime = _currentTime,
                IdentityProvider = "local",
                ClientId = ClientId,
                Scope = scopes,
                Audiences = ["https://api.example.com/"]
            }
        };

        var (_, authContext) = (await _service.AuthenticateByAccessTokenAsync(SingleIssuer.Tenant, jwt, CreateClientInfo())).GetSuccess();

        Assert.Equal(ClientId, authContext.ClientId);
        Assert.Equal(scopes, authContext.Scope);
        Assert.NotNull(authContext.Resources);
        Assert.Single(authContext.Resources);
        Assert.Equal("https://api.example.com/", authContext.Resources[0].ToString());
    }

    [Fact]
    public async Task AuthenticateByAccessToken_WithSelfAudience_ShouldSetResourcesNull()
    {
        var jwt = new JsonWebToken
        {
            Payload =
            {
                Subject = UserId,
                SessionId = SessionId,
                AuthenticationTime = _currentTime,
                IdentityProvider = "local",
                ClientId = ClientId,
                Scope = [Scopes.OpenId],
                Audiences = [ClientId]
            }
        };

        var (_, authContext) = (await _service.AuthenticateByAccessTokenAsync(SingleIssuer.Tenant, jwt, CreateClientInfo())).GetSuccess();

        Assert.Null(authContext.Resources);
    }

    [Fact]
    public async Task AuthenticateByAccessToken_ShouldReconstructAdditionalClaims()
    {
        var jwt = new JsonWebToken
        {
            Payload =
            {
                Subject = UserId,
                SessionId = SessionId,
                AuthenticationTime = _currentTime,
                IdentityProvider = "local",
                ClientId = ClientId,
                Scope = [Scopes.OpenId],
                ["department"] = "Engineering",
                ["employee_id"] = "EMP123"
            }
        };

        var (authSession, _) = (await _service.AuthenticateByAccessTokenAsync(SingleIssuer.Tenant, jwt, CreateClientInfo())).GetSuccess();

        Assert.NotNull(authSession.AdditionalClaims);
        Assert.Equal("Engineering", authSession.AdditionalClaims["department"]?.GetValue<string>());
        Assert.Equal("EMP123", authSession.AdditionalClaims["employee_id"]?.GetValue<string>());
    }

    [Theory]
    [InlineData(30, 30)]
    [InlineData(300, 60)]
    public async Task CreateAccessToken_WithALatestExpiry_ExpiresNoLaterThanIt(int boundMinutes, int expectedMinutes)
    {
        var clientInfo = CreateClientInfo(accessTokenExpiresIn: TimeSpan.FromMinutes(60));
        JsonWebToken? capturedToken = null;
        _jwtFormatter
            .Setup(f => f.FormatAsync(TestTenant.Matched, It.IsAny<JsonWebToken>(), It.IsAny<ClientInfo?>(), It.IsAny<ServiceJwtEncryption>()))
            .Callback<TenantDefinition, JsonWebToken, ClientInfo?, ServiceJwtEncryption>((_, jwt, _, _) => capturedToken = jwt)
            .ReturnsAsync(EncodedToken);

        await _service.CreateAccessTokenAsync(
            SingleIssuer.Tenant, CreateAuthSession(), CreateAuthorizationContext(), clientInfo, grantId: null,
            _currentTime.AddMinutes(boundMinutes));

        Assert.Equal(_currentTime.AddMinutes(expectedMinutes), capturedToken!.Payload.ExpiresAt);
    }

    [Fact]
    public async Task CreateAccessToken_WithCustomExpiration_ShouldRespectClientConfig()
    {
        var authSession = CreateAuthSession();
        var authContext = CreateAuthorizationContext();
        var customExpiration = TimeSpan.FromHours(2);
        var clientInfo = CreateClientInfo(accessTokenExpiresIn: customExpiration);

        JsonWebToken? capturedToken = null;
        _jwtFormatter
            .Setup(f => f.FormatAsync(TestTenant.Matched, It.IsAny<JsonWebToken>(), It.IsAny<ClientInfo?>(), It.IsAny<ServiceJwtEncryption>()))
            .Callback<TenantDefinition, JsonWebToken, ClientInfo?, ServiceJwtEncryption>((_, jwt, _, _) => capturedToken = jwt)
            .ReturnsAsync(EncodedToken);

        await _service.CreateAccessTokenAsync(SingleIssuer.Tenant, authSession, authContext, clientInfo, grantId: null, null);

        Assert.NotNull(capturedToken);
        Assert.Equal(_currentTime + customExpiration, capturedToken.Payload.ExpiresAt);
    }

    [Fact]
    public async Task AuthenticateByAccessToken_PairwiseSubjectDoesNotOpen_ReturnsInvalidToken()
    {
        // A valid pseudonym of another sector, so it cannot open for the presenting client.
        var converter = new SubjectTypeConverter(
            new PairwiseSubjectSettings { Salt = Convert.ToBase64String(new byte[32]) });
        var service = new AccessTokenService(
            new FakeTimeProvider(_currentTime),
            Mock.Of<ITokenIdGenerator>(),
            Mock.Of<IAuthServiceJwtFormatter>(),
            new FixedSubjectTypeConverter(converter),
            Options.Create(new OidcOptions()),
            SingleIssuer.LicensedCatalog,
            new AudienceKeyResolver(NoResources, NoResourceKeys, Encrypting()),
            ScopeClaims.Of(),
            NullLogger<AccessTokenService>.Instance);

        var presentingClient = new ClientInfo(ClientId)
        {
            SubjectType = SubjectTypes.Pairwise,
            SectorIdentifier = "sector.example.com",
        };
        var foreignSectorSub = converter.Convert("real-user", new ClientInfo("other")
        {
            SubjectType = SubjectTypes.Pairwise,
            SectorIdentifier = "other.example.com",
        });
        var jwt = new JsonWebToken
        {
            Payload =
            {
                Subject = foreignSectorSub,
                SessionId = SessionId,
                AuthenticationTime = _currentTime,
                IdentityProvider = "local",
                ClientId = ClientId,
                Scope = [Scopes.OpenId],
            },
        };

        var result = await service.AuthenticateByAccessTokenAsync(SingleIssuer.Tenant, jwt, presentingClient);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidToken, error.Error);
    }

    // RFC 8693 section 4.1 actors are sealed for the sector as sub is, or act.sub leaks the real identifier.
    [Fact]
    public async Task APairwiseDelegatedToken_SealsEveryActorAsItsSubject_AndOpensThemBack()
    {
        var converter = new SubjectTypeConverter(
            new PairwiseSubjectSettings { Salt = Convert.ToBase64String(new byte[32]) });
        _jwtFormatter
            .Setup(f => f.FormatAsync(TestTenant.Matched, It.IsAny<JsonWebToken>(), It.IsAny<ClientInfo?>(), It.IsAny<ServiceJwtEncryption>()))
            .ReturnsAsync(EncodedToken);
        var service = new AccessTokenService(
            new FakeTimeProvider(_currentTime),
            Mock.Of<ITokenIdGenerator>(),
            _jwtFormatter.Object,
            new FixedSubjectTypeConverter(converter),
            Options.Create(new OidcOptions()),
            SingleIssuer.LicensedCatalog,
            new AudienceKeyResolver(NoResources, NoResourceKeys, Encrypting()),
            ScopeClaims.Of(),
            NullLogger<AccessTokenService>.Instance);
        var client = new ClientInfo(ClientId)
        {
            SubjectType = SubjectTypes.Pairwise,
            SectorIdentifier = "sector.example.com",
        };
        var actor = new JsonObject
        {
            [IanaClaimTypes.Sub] = "current-actor",
            [IanaClaimTypes.Act] = new JsonObject { [IanaClaimTypes.Sub] = "prior-actor" },
        };
        var context = CreateAuthorizationContext() with { Actor = actor };

        var issued = await service.CreateAccessTokenAsync(
            SingleIssuer.Tenant, CreateAuthSession(), context, client, grantId: null, null);

        var act = Assert.IsType<JsonObject>(issued.Token.Payload.Json[IanaClaimTypes.Act]);
        Assert.Equal(converter.Convert("current-actor", client), act[IanaClaimTypes.Sub]!.GetValue<string>());
        var prior = Assert.IsType<JsonObject>(act[IanaClaimTypes.Act]);
        Assert.Equal(converter.Convert("prior-actor", client), prior[IanaClaimTypes.Sub]!.GetValue<string>());
        Assert.Equal("current-actor", actor[IanaClaimTypes.Sub]!.GetValue<string>());

        var authenticated = await service.AuthenticateByAccessTokenAsync(SingleIssuer.Tenant, issued.Token, client);

        Assert.True(authenticated.TryGetSuccess(out var grant));
        Assert.True(JsonNode.DeepEquals(actor, grant.Context.Actor));
    }

    [Fact]
    public async Task CreateAccessToken_ShouldCallFormatterOnce()
    {
        var authSession = CreateAuthSession();
        var authContext = CreateAuthorizationContext();
        var clientInfo = CreateClientInfo();

        _jwtFormatter
            .Setup(f => f.FormatAsync(TestTenant.Matched, It.IsAny<JsonWebToken>(), It.IsAny<ClientInfo?>(), It.IsAny<ServiceJwtEncryption>()))
            .ReturnsAsync(EncodedToken);

        await _service.CreateAccessTokenAsync(SingleIssuer.Tenant, authSession, authContext, clientInfo, grantId: null, null);

        _jwtFormatter.Verify(f => f.FormatAsync(TestTenant.Matched, It.IsAny<JsonWebToken>(), It.IsAny<ClientInfo?>(), It.IsAny<ServiceJwtEncryption>()), Times.Once);
    }

    private static AuthSession CreateAuthSession() =>
        new(
            Subject: UserId,
            SessionId: SessionId,
            AuthenticationTime: new DateTimeOffset(2024, 1, 15, 11, 50, 0, TimeSpan.Zero),
            IdentityProvider: "local");

    private static AuthorizationContext CreateAuthorizationContext() =>
        new(ClientId, [Scopes.OpenId, Scopes.Profile], null);

    private static ClientInfo CreateClientInfo(TimeSpan? accessTokenExpiresIn = null)
    {
        var clientInfo = new ClientInfo(ClientId);
        if (accessTokenExpiresIn.HasValue)
            clientInfo.AccessTokenExpiresIn = accessTokenExpiresIn.Value;
        return clientInfo;
    }

    private static readonly Uri OrdersApi = new("https://orders.example.com");
    private static readonly Uri BillingApi = new("https://billing.example.com");

    private AccessTokenService CreateServiceWithResources(
        Dictionary<Uri, JsonWebKey[]> resources,
        bool filterByLocation = false,
        OidcOptions? options = null)
    {
        var manager = new Mock<IResourceManager>(MockBehavior.Strict);
        var keys = new Mock<IResourceKeysProvider>(MockBehavior.Strict);

        foreach (var (uri, resourceKeys) in resources)
        {
            var definition = new ResourceDefinition(uri);
            var captured = definition;
            manager.Setup(m => m.TryGet(TestTenant.Matched, uri, out captured)).Returns(true);
            keys.Setup(k => k.GetEncryptionKeys(definition)).Returns(resourceKeys.ToAsyncEnumerable());
        }

        var tokenIdGenerator = new Mock<ITokenIdGenerator>(MockBehavior.Strict);
        tokenIdGenerator.Setup(g => g.GenerateTokenId()).Returns(TokenId);

        return new AccessTokenService(
            new FakeTimeProvider(_currentTime),
            tokenIdGenerator.Object,
            _jwtFormatter.Object,
            new FixedSubjectTypeConverter(new SubjectTypeConverter()),
            Options.Create(options ?? new OidcOptions { FilterAuthorizationDetailsByLocation = filterByLocation }),
            SingleIssuer.LicensedCatalog,
            new AudienceKeyResolver(manager.Object, keys.Object, Encrypting()),
            ScopeClaims.Of(),
            NullLogger<AccessTokenService>.Instance);
    }

    private static ProfiledJwtIssuer Encrypting()
    {
        var creator = new Mock<IJsonWebTokenCreator>(MockBehavior.Strict);
        creator
            .Setup(c => c.EncryptedResponseAlgorithmsSupported)
            .Returns([EncryptionAlgorithms.KeyManagement.RsaOaep, EncryptionAlgorithms.KeyManagement.RsaOaep256]);
        return new ProfiledJwtIssuer(creator.Object, TestEncryptionAlgorithms.Every);
    }

    [Theory]
    [InlineData(SigningAlgorithms.RS256)]
    [InlineData(EncryptionAlgorithms.KeyManagement.Rsa1_5)]
    public async Task CreateAccessToken_ResourceSetLeadsWithAKeyNothingEncryptsTo_EncryptsToTheNextOne(
        string firstKeyAlgorithm)
    {
        var unusable = new RsaJsonWebKey { Modulus = TestKeyMaterial.Rsa2048Modulus, KeyId = "orders-first", Algorithm = firstKeyAlgorithm };
        var resourceKey = new RsaJsonWebKey
        {
            KeyId = "orders-enc",
            Algorithm = EncryptionAlgorithms.KeyManagement.RsaOaep256,
        };
        var service = CreateServiceWithResources(new() { [OrdersApi] = [unusable, resourceKey] });

        ServiceJwtEncryption? capturedPolicy = null;
        _jwtFormatter
            .Setup(f => f.FormatAsync(
                TestTenant.Matched, It.IsAny<JsonWebToken>(), It.IsAny<ClientInfo>(), It.IsAny<ServiceJwtEncryption>()))
            .Callback<TenantDefinition, JsonWebToken, ClientInfo?, ServiceJwtEncryption>(
                (_, _, _, policy) => capturedPolicy = policy)
            .ReturnsAsync(EncodedToken);

        await service.CreateAccessTokenAsync(
            SingleIssuer.Tenant, CreateAuthSession(), ContextFor(OrdersApi), CreateClientInfo(), grantId: null, null);

        Assert.Same(resourceKey, capturedPolicy?.Key);
    }

    [Fact]
    public async Task CreateAccessToken_ResourcePublishesOnlyKeysNothingEncryptsTo_IsRefused()
    {
        var signingOnly = new RsaJsonWebKey { Modulus = TestKeyMaterial.Rsa2048Modulus, KeyId = "orders-sig", Algorithm = SigningAlgorithms.RS256 };
        var service = CreateServiceWithResources(new() { [OrdersApi] = [signingOnly] });

        var refused = await Assert.ThrowsAsync<AudienceKeyRefusedException>(() => service.CreateAccessTokenAsync(
            SingleIssuer.Tenant, CreateAuthSession(), ContextFor(OrdersApi), CreateClientInfo(), grantId: null, null));

        Assert.Equal([OrdersApi], refused.Resources);
    }

    [Fact]
    public async Task CreateAccessToken_EncryptionTurnedOff_IgnoresTheResourceKeys()
    {
        var signingOnly = new RsaJsonWebKey { Modulus = TestKeyMaterial.Rsa2048Modulus, KeyId = "orders-sig", Algorithm = SigningAlgorithms.RS256 };
        var options = new OidcOptions();
        options.ServiceTokens.AccessToken.Encrypt = false;
        var service = CreateServiceWithResources(new() { [OrdersApi] = [signingOnly] }, options: options);

        ServiceJwtEncryption? capturedPolicy = null;
        _jwtFormatter
            .Setup(f => f.FormatAsync(
                TestTenant.Matched, It.IsAny<JsonWebToken>(), It.IsAny<ClientInfo>(), It.IsAny<ServiceJwtEncryption>()))
            .Callback<TenantDefinition, JsonWebToken, ClientInfo?, ServiceJwtEncryption>(
                (_, _, _, policy) => capturedPolicy = policy)
            .ReturnsAsync(EncodedToken);

        await service.CreateAccessTokenAsync(
            SingleIssuer.Tenant, CreateAuthSession(), ContextFor(OrdersApi), CreateClientInfo(), grantId: null, null);

        Assert.NotNull(capturedPolicy);
        Assert.Null(capturedPolicy.Key);
    }

    private static AuthorizationContext ContextFor(params Uri[] resources) =>
        new(ClientId, [Scopes.OpenId], null) { Resources = resources };

    [Fact]
    public async Task CreateAccessToken_ResourcePublishesKey_EncryptsToThatKey()
    {
        var resourceKey = new RsaJsonWebKey { Modulus = TestKeyMaterial.Rsa2048Modulus, KeyId = "orders-enc" };
        var service = CreateServiceWithResources(new() { [OrdersApi] = [resourceKey] });

        ServiceJwtEncryption? capturedPolicy = null;
        _jwtFormatter
            .Setup(f => f.FormatAsync(TestTenant.Matched, It.IsAny<JsonWebToken>(), It.IsAny<ClientInfo?>(), It.IsAny<ServiceJwtEncryption>()))
            .Callback<TenantDefinition, JsonWebToken, ClientInfo?, ServiceJwtEncryption>((_, _, _, policy) => capturedPolicy = policy)
            .ReturnsAsync(EncodedToken);

        await service.CreateAccessTokenAsync(
            SingleIssuer.Tenant, CreateAuthSession(), ContextFor(OrdersApi), CreateClientInfo(), grantId: null, null);

        Assert.NotNull(capturedPolicy);
        Assert.Same(resourceKey, capturedPolicy.Key);
    }

    [Fact]
    public async Task CreateAccessToken_ResourcePublishesNoKey_LeavesPolicyUntouched()
    {
        var service = CreateServiceWithResources(new() { [OrdersApi] = [] });

        ServiceJwtEncryption? capturedPolicy = null;
        _jwtFormatter
            .Setup(f => f.FormatAsync(TestTenant.Matched, It.IsAny<JsonWebToken>(), It.IsAny<ClientInfo?>(), It.IsAny<ServiceJwtEncryption>()))
            .Callback<TenantDefinition, JsonWebToken, ClientInfo?, ServiceJwtEncryption>((_, _, _, policy) => capturedPolicy = policy)
            .ReturnsAsync(EncodedToken);

        await service.CreateAccessTokenAsync(
            SingleIssuer.Tenant, CreateAuthSession(), ContextFor(OrdersApi), CreateClientInfo(), grantId: null, null);

        Assert.NotNull(capturedPolicy);
        Assert.Null(capturedPolicy.Key);
    }

    // Compact JWE has a single recipient; RFC 8707 section 3 lets the server refuse several resources.
    [Fact]
    public async Task CreateAccessToken_SeveralResourcesPublishKeys_IsRefused()
    {
        var service = CreateServiceWithResources(new()
        {
            [OrdersApi] = [new RsaJsonWebKey { Modulus = TestKeyMaterial.Rsa2048Modulus, KeyId = "orders-enc" }],
            [BillingApi] = [new RsaJsonWebKey { Modulus = TestKeyMaterial.Rsa2048Modulus, KeyId = "billing-enc" }],
        });

        var refused = await Assert.ThrowsAsync<AudienceKeyRefusedException>(
            async () => await service.CreateAccessTokenAsync(
                SingleIssuer.Tenant, CreateAuthSession(), ContextFor(OrdersApi, BillingApi), CreateClientInfo(), grantId: null, null));

        Assert.Equal([OrdersApi, BillingApi], refused.Resources);
    }

    private static AuthorizationContext ContextAddressedTo(Uri[] resources, JsonArray details) =>
        new(ClientId, [Scopes.OpenId], null) { Resources = resources, AuthorizationDetails = details };

    private static JsonArray DetailsForPayments(params string?[] locations) =>
        new(locations
            .Select(location => location is null
                ? new JsonObject { ["type"] = "payment_initiation" }
                : new JsonObject
                {
                    ["type"] = "payment_initiation",
                    ["locations"] = new JsonArray(location),
                })
            .Cast<JsonNode?>()
            .ToArray());

    private async Task<JsonWebToken> MintAsync(AccessTokenService service, AuthorizationContext context)
    {
        JsonWebToken? captured = null;
        _jwtFormatter
            .Setup(f => f.FormatAsync(TestTenant.Matched, It.IsAny<JsonWebToken>(), It.IsAny<ClientInfo?>(), It.IsAny<ServiceJwtEncryption>()))
            .Callback<TenantDefinition, JsonWebToken, ClientInfo?, ServiceJwtEncryption>((_, jwt, _, _) => captured = jwt)
            .ReturnsAsync(EncodedToken);

        await service.CreateAccessTokenAsync(SingleIssuer.Tenant, CreateAuthSession(), context, CreateClientInfo(), grantId: null, null);

        Assert.NotNull(captured);
        return captured;
    }

    // RFC 9396 section 2.2 makes locations optional: an entry without it names no server and stays.
    [Fact]
    public async Task CreateAccessToken_ForOneResource_KeepsOnlyTheDetailsAddressedToIt()
    {
        var service = CreateServiceWithResources(new() { [OrdersApi] = [] }, filterByLocation: true);
        var context = ContextAddressedTo(
            [OrdersApi],
            DetailsForPayments(OrdersApi.OriginalString, BillingApi.OriginalString, null));

        var token = await MintAsync(service, context);

        var details = Assert.IsType<JsonArray>(token.Payload.Json[IanaClaimTypes.AuthorizationDetails]);
        var located = details
            .Select(entry => entry?["locations"]?.ToJsonString())
            .ToList();

        Assert.Equal(2, details.Count);
        Assert.Contains($"[\"{OrdersApi.OriginalString}\"]", located);
        Assert.Contains(null, located);
        Assert.DoesNotContain($"[\"{BillingApi.OriginalString}\"]", located);
    }

    [Fact]
    public async Task CreateAccessToken_WhenEveryDetailNamesAnotherResource_OmitsTheClaim()
    {
        var service = CreateServiceWithResources(new() { [OrdersApi] = [] }, filterByLocation: true);
        var context = ContextAddressedTo([OrdersApi], DetailsForPayments(BillingApi.OriginalString));

        var token = await MintAsync(service, context);

        // ContainsKey, since the indexer answers null for an absent member and a present null alike;
        // RFC 9396 section 14.2 registers the claim as a JSON array.
        Assert.False(token.Payload.Json.ContainsKey(IanaClaimTypes.AuthorizationDetails));
    }

    [Fact]
    public async Task CreateAccessToken_WithoutTheSwitch_KeepsEveryDetail()
    {
        var token = await MintAsync(
            CreateServiceWithResources(new() { [OrdersApi] = [] }),
            ContextAddressedTo(
                [OrdersApi],
                DetailsForPayments(OrdersApi.OriginalString, BillingApi.OriginalString, null)));

        var details = Assert.IsType<JsonArray>(token.Payload.Json[IanaClaimTypes.AuthorizationDetails]);
        Assert.Equal(3, details.Count);
        Assert.Equal([OrdersApi.OriginalString], token.Payload.Audiences);
    }

    // FAPI 1.0 Part 2 section 8.6.1 forbids RSA1_5 for JWE.
    [Theory]
    [InlineData(ClientSecurityProfile.Fapi1Advanced, false)]
    [InlineData(ClientSecurityProfile.None, true)]
    public async Task CreateAccessToken_ToAResourceKeyDeclaringRsa1_5_IsIssuedOnlyWithoutAProfile(
        ClientSecurityProfile profile, bool issued)
    {
        var resourceKey = new RsaJsonWebKey
        {
            KeyId = "orders-enc",
            Algorithm = EncryptionAlgorithms.KeyManagement.Rsa1_5,
        };
        var definition = new ResourceDefinition(OrdersApi);
        var captured = definition;
        var manager = new Mock<IResourceManager>(MockBehavior.Strict);
        manager.Setup(m => m.TryGet(TestTenant.Matched, OrdersApi, out captured)).Returns(true);
        var resourceKeys = new Mock<IResourceKeysProvider>(MockBehavior.Strict);
        resourceKeys.Setup(k => k.GetEncryptionKeys(definition)).Returns(new JsonWebKey[] { resourceKey }.ToAsyncEnumerable());

        // Signed with an algorithm the profile admits, so what is judged is the encryption alone
        var serviceKeys = new Mock<IAuthServiceKeysProvider>(MockBehavior.Strict);
        serviceKeys
            .Setup(k => k.GetSigningKeys(TestTenant.Matched, true))
            .Returns(new JsonWebKey[] { new RsaJsonWebKey { Modulus = TestKeyMaterial.Rsa2048Modulus, KeyId = "sig", Algorithm = SigningAlgorithms.PS256 } }
                .ToAsyncEnumerable());
        var options = new OidcOptions();
        options.ServiceTokens.AccessToken.Signing.Algorithm = SigningAlgorithms.PS256;

        var creator = new Mock<IJsonWebTokenCreator>(MockBehavior.Strict);
        // A host that registered RSA1_5, so what is judged is the profile alone
        creator
            .Setup(c => c.EncryptedResponseAlgorithmsSupported)
            .Returns([EncryptionAlgorithms.KeyManagement.Rsa1_5, EncryptionAlgorithms.KeyManagement.RsaOaep256]);
        string? keyManagement = null;
        creator
            .Setup(c => c.IssueAsync(
                It.IsAny<JsonWebToken>(), It.IsAny<JsonWebKey?>(), resourceKey, It.IsAny<string>(), It.IsAny<string>()))
            .Callback<JsonWebToken, JsonWebKey?, JsonWebKey?, string, string>((_, _, _, algorithm, _) => keyManagement = algorithm)
            .ReturnsAsync(EncodedToken);

        var tokenIdGenerator = new Mock<ITokenIdGenerator>(MockBehavior.Strict);
        tokenIdGenerator.Setup(g => g.GenerateTokenId()).Returns(TokenId);
        var service = new AccessTokenService(
            new FakeTimeProvider(_currentTime),
            tokenIdGenerator.Object,
            new AuthServiceJwtFormatter(new ProfiledJwtIssuer(creator.Object, TestEncryptionAlgorithms.Every), serviceKeys.Object, TestEncryptionAlgorithms.Every, Abblix.Oidc.Server.UnitTests.TestInfrastructure.TestSigningAlgorithms.Registered),
            new FixedSubjectTypeConverter(new SubjectTypeConverter()),
            Options.Create(options),
            SingleIssuer.LicensedCatalog,
            new AudienceKeyResolver(manager.Object, resourceKeys.Object, new ProfiledJwtIssuer(creator.Object, TestEncryptionAlgorithms.Every)),
            ScopeClaims.Of(),
            NullLogger<AccessTokenService>.Instance);
        var tenant = new TestIssuer { DefaultSecurityProfile = profile }.ToTenant();

        try
        {
            await service.CreateAccessTokenAsync(
                tenant, CreateAuthSession(), ContextFor(OrdersApi), CreateClientInfo(), grantId: null, null);
        }
        catch (AudienceKeyRefusedException refused) when (!issued)
        {
            Assert.Equal([OrdersApi], refused.Resources);
        }

        Assert.Equal(issued ? EncryptionAlgorithms.KeyManagement.Rsa1_5 : null, keyManagement);
    }

    [Theory]
    [InlineData(ClientSecurityProfile.Fapi1Advanced, "rsa1_5")]
    [InlineData(ClientSecurityProfile.None, "ec")]
    [InlineData(ClientSecurityProfile.None, "oct")]
    public async Task CreateAccessToken_AKeyNothingCanBeEncryptedToUnderTheProfile_IsPassedOverForTheNext(
        ClientSecurityProfile profile, string firstKey)
    {
        JsonWebKey unusable = firstKey switch
        {
            "rsa1_5" => new RsaJsonWebKey { Modulus = TestKeyMaterial.Rsa2048Modulus, KeyId = "first", Algorithm = EncryptionAlgorithms.KeyManagement.Rsa1_5 },
            "ec" => JsonWebKeyFactory.CreateEllipticCurve(EllipticCurveTypes.P256, SigningAlgorithms.ES256)
                .Sanitize(includePrivateKeys: false) with { KeyId = "first", Algorithm = null, Usage = null },
            "oct" => new OctetJsonWebKey { KeyId = "first", KeyValue = new byte[16] },
            _ => throw new ArgumentOutOfRangeException(nameof(firstKey), firstKey, null),
        };
        var oaep = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Encryption)
            .Sanitize(includePrivateKeys: false) with { KeyId = "oaep", Algorithm = null };
        var definition = new ResourceDefinition(OrdersApi);
        var captured = definition;
        var manager = new Mock<IResourceManager>(MockBehavior.Strict);
        manager.Setup(m => m.TryGet(TestTenant.Matched, OrdersApi, out captured)).Returns(true);
        var resourceKeys = new Mock<IResourceKeysProvider>(MockBehavior.Strict);
        resourceKeys.Setup(k => k.GetEncryptionKeys(definition))
            .Returns(new[] { unusable, oaep }.ToAsyncEnumerable());

        var signingKey = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.PS256);
        var serviceKeys = new Mock<IAuthServiceKeysProvider>(MockBehavior.Strict);
        serviceKeys
            .Setup(k => k.GetSigningKeys(TestTenant.Matched, true))
            .Returns(new JsonWebKey[] { signingKey }.ToAsyncEnumerable());
        var options = new OidcOptions();
        options.ServiceTokens.AccessToken.Signing.Algorithm = SigningAlgorithms.PS256;

        // The real creator, registering RSA1_5 as a host may, so the profile alone passes that key over
        var services = new ServiceCollection();
        services.AddSingleton(TimeProvider.System);
        services.AddLogging();
        services.AddJsonWebTokens();
        services.AddRsaPkcs1KeyManagement();
        var creator = services.BuildServiceProvider().GetRequiredService<IJsonWebTokenCreator>();

        var tokenIdGenerator = new Mock<ITokenIdGenerator>(MockBehavior.Strict);
        tokenIdGenerator.Setup(g => g.GenerateTokenId()).Returns(TokenId);
        var service = new AccessTokenService(
            new FakeTimeProvider(_currentTime),
            tokenIdGenerator.Object,
            new AuthServiceJwtFormatter(new ProfiledJwtIssuer(creator, TestEncryptionAlgorithms.Every), serviceKeys.Object, TestEncryptionAlgorithms.Every, Abblix.Oidc.Server.UnitTests.TestInfrastructure.TestSigningAlgorithms.Registered),
            new FixedSubjectTypeConverter(new SubjectTypeConverter()),
            Options.Create(options),
            SingleIssuer.LicensedCatalog,
            new AudienceKeyResolver(manager.Object, resourceKeys.Object, new ProfiledJwtIssuer(creator, TestEncryptionAlgorithms.Every)),
            ScopeClaims.Of(),
            NullLogger<AccessTokenService>.Instance);
        var tenant = new TestIssuer { DefaultSecurityProfile = profile }.ToTenant();

        var issued = await service.CreateAccessTokenAsync(
            tenant, CreateAuthSession(), ContextFor(OrdersApi), CreateClientInfo(), grantId: null, null);

        var header = System.Text.Json.Nodes.JsonNode.Parse(
            System.Buffers.Text.Base64Url.DecodeFromChars(issued.EncodedJwt.Split('.')[0]))!;
        Assert.Equal("oaep", header[JwtClaimTypes.KeyId]?.GetValue<string>());
        Assert.Equal(EncryptionAlgorithms.KeyManagement.RsaOaep256, header[JwtClaimTypes.Algorithm]?.GetValue<string>());
    }
}
