// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Features.Tokens.Validation;
using Microsoft.Extensions.DependencyInjection;
using System;
using System.Linq;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Utils;
using Abblix.Oidc.Server.Features.ClientAuthentication;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Jwt.ReplayPrevention;
using Abblix.Oidc.Server.Features.ReplayPrevention;
using Abblix.Oidc.Server.Model;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Time.Testing;
using Moq;
using Xunit;
using JsonWebToken = Abblix.Jwt.JsonWebToken;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Microsoft.Extensions.Options;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Common;

namespace Abblix.Oidc.Server.UnitTests.Features.ClientAuthentication;

public class ClientSecretJwtAuthenticatorTests
{
    // A header naming HS256, so the assertion is one client_secret_jwt reads; the validator double ignores the rest
    private const string SecretSignedAssertion = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.test.signature";

    private const string ClientId = TestConstants.DefaultClientId;
    private const string ClientSecret = "test_secret_for_hmac_signing";
    private const string IssuerIdentifier = "https://issuer.example.com";
    private const string TokenEndpoint = IssuerIdentifier + "/connect/token";
    private const string AnotherRecipient = "https://another.example.com";

    private static readonly TenantDefinition Tenant = new TestIssuer { Issuer = new Uri(IssuerIdentifier) }.ToTenant();

    private readonly Mock<IJsonWebTokenValidator> _tokenValidator;
    private readonly Mock<IClientInfoProvider> _clientInfoProvider;
    private readonly FakeTimeProvider _clock;
    private readonly Mock<IReplayCache> _replayCache;
    private readonly ClientSecretJwtAuthenticator _authenticator;

    public ClientSecretJwtAuthenticatorTests()
    {
        var logger = new Mock<ILogger<ClientSecretJwtAuthenticator>>();
        _tokenValidator = new Mock<IJsonWebTokenValidator>(MockBehavior.Strict);
        _clientInfoProvider = new Mock<IClientInfoProvider>(MockBehavior.Strict);
        _clock = new FakeTimeProvider();
        _replayCache = new Mock<IReplayCache>(MockBehavior.Strict);

        _authenticator = new ClientSecretJwtAuthenticator(
            logger.Object,
            _clock,
            _replayCache.Object,
            ClientSecretJwtServices.With(new ProfiledJwtValidator(_tokenValidator.Object), _clock),
            DefaultOidcOptions.Monitor());
    }

    [Theory]
    [InlineData(SigningAlgorithms.HS256, true)]
    [InlineData(SigningAlgorithms.HS512, true)]
    [InlineData(AssertionHeaders.Encrypted, true)]
    [InlineData(SigningAlgorithms.PS256, false)]
    [InlineData(SigningAlgorithms.None, false)]
    [InlineData("XS512", false)]
    [InlineData(AssertionHeaders.Unreadable, false)]
    public async Task AnAssertion_IsReadOnlyWhenSignedWithAnHsAlgorithm(string form, bool read)
    {
        var assertion = AssertionHeaders.Assertion(form);
        _tokenValidator
            .Setup(v => v.ValidateAsync(assertion, It.IsAny<ValidationParameters>()))
            .ReturnsAsync(new JwtValidationError(JwtError.InvalidToken, "not the subject of this test"));

        var result = await _authenticator.TryAuthenticateClientAsync(
            Tenant,
            new ClientRequest { ClientAssertionType = ClientAssertionTypes.JwtBearer, ClientAssertion = assertion },
            _clientInfoProvider.Object);

        Assert.Equal(!read, result.GetFailure() is UnauthenticatedCallerError);
        _tokenValidator.Verify(
            v => v.ValidateAsync(assertion, It.IsAny<ValidationParameters>()),
            read ? Times.Once() : Times.Never());
    }

    [Fact]
    public async Task TryAuthenticateClientAsync_WithoutAssertionType_ShouldReturnNull()
    {
        var request = new ClientRequest
        {
            ClientAssertionType = null,
            ClientAssertion = SecretSignedAssertion
        };

        var result = await _authenticator.TryAuthenticateClientAsync(Tenant, request, _clientInfoProvider.Object);

        Assert.False(result.TryGetSuccess(out _));
    }

    [Fact]
    public async Task TryAuthenticateClientAsync_WithWrongAssertionType_ShouldReturnNull()
    {
        var request = new ClientRequest
        {
            ClientAssertionType = "wrong-assertion-type",
            ClientAssertion = SecretSignedAssertion
        };

        var result = await _authenticator.TryAuthenticateClientAsync(Tenant, request, _clientInfoProvider.Object);

        Assert.False(result.TryGetSuccess(out _));
    }

    [Fact]
    public async Task TryAuthenticateClientAsync_WithoutAssertion_ShouldReturnNull()
    {
        var request = new ClientRequest
        {
            ClientAssertionType = ClientAssertionTypes.JwtBearer,
            ClientAssertion = null
        };

        var result = await _authenticator.TryAuthenticateClientAsync(Tenant, request, _clientInfoProvider.Object);

        Assert.False(result.TryGetSuccess(out _));
    }

    [Fact]
    public async Task TryAuthenticateClientAsync_WithEmptyAssertion_ShouldReturnNull()
    {
        var request = new ClientRequest
        {
            ClientAssertionType = ClientAssertionTypes.JwtBearer,
            ClientAssertion = ""
        };

        var result = await _authenticator.TryAuthenticateClientAsync(Tenant, request, _clientInfoProvider.Object);

        Assert.False(result.TryGetSuccess(out _));
    }

    // RFC 10070 section 4: the issuer identifier is the sole audience, compared as written (RFC 3986 section 6.2.1);
    // the refusal comes before the jti is reserved, which the strict replay cache would report
    [Theory]
    [InlineData(IssuerIdentifier + "/token")]
    [InlineData("https://ISSUER.example.com")]
    [InlineData("HTTPS://issuer.example.com")]
    [InlineData("https://issuer.example.com:443")]
    [InlineData(IssuerIdentifier + "/")]
    [InlineData(IssuerIdentifier, "https://another.example.com")]
    public async Task TryAuthenticateClientAsync_AnAudienceOtherThanTheIssuerAlone_IsRefused(params string[] audiences)
    {
        const string jwt = SecretSignedAssertion;
        var clientInfo = new ClientInfo(ClientId)
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretJwt,
            ClientSecrets = [new ClientSecret { Value = ClientSecret }]
        };

        var token = CreateMockToken(ClientId, ClientId, [IssuerIdentifier], "jti", _clock.GetUtcNow().AddMinutes(5));
        token.Payload.Audiences = audiences;

        _tokenValidator
            .Setup(v => v.ValidateAsync(jwt, It.IsAny<ValidationParameters>()))
            .Returns(new Func<string, ValidationParameters, Task<Result<JsonWebToken, JwtValidationError>>>(async (_, parameters) =>
            {
                await parameters.ResolveIssuerSigningKeys!(ClientId).ToArrayAsync();
                return await parameters.ValidateIssuer!(ClientId)
                    ? token
                    : new JwtValidationError(JwtError.InvalidToken, "Invalid issuer");
            }));

        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, ClientId))
            .ReturnsAsync(clientInfo);

        var result = await _authenticator.TryAuthenticateClientAsync(Tenant, new ClientRequest
        {
            ClientAssertionType = ClientAssertionTypes.JwtBearer,
            ClientAssertion = jwt,
        }, _clientInfoProvider.Object);

        Assert.False(result.TryGetSuccess(out _));
    }

    // A client granted it may name the token endpoint URL, as OpenID Connect Core 1.0 section 9 recommends
    [Theory]
    [InlineData(ClientAssertionAudiences.Issuer | ClientAssertionAudiences.TokenEndpoint, new[] { TokenEndpoint }, true)]
    [InlineData(ClientAssertionAudiences.Issuer, new[] { TokenEndpoint }, false)]
    [InlineData(ClientAssertionAudiences.Issuer | ClientAssertionAudiences.TokenEndpoint, new[] { AnotherRecipient, TokenEndpoint }, false)]
    [InlineData(ClientAssertionAudiences.Issuer | ClientAssertionAudiences.TokenEndpoint | ClientAssertionAudiences.AllowArray, new[] { AnotherRecipient, TokenEndpoint }, true)]
    public async Task TryAuthenticateClientAsync_TokenEndpointAudience_IsAcceptedInTheFormsTheClientIsAllowed(
        ClientAssertionAudiences audiences, string[] audience, bool accepted)
    {
        const string jwt = SecretSignedAssertion;
        var clientInfo = new ClientInfo(ClientId)
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretJwt,
            ClientSecrets = [new ClientSecret { Value = ClientSecret }],
            ClientAssertionAudiences = audiences,
        };

        var token = CreateMockToken(ClientId, ClientId, audience, "jti-token-endpoint", _clock.GetUtcNow().AddMinutes(5));
        token.Payload.Json[JwtClaimTypes.Audience] = audience is [var only]
            ? only
            : new JsonArray([.. audience.Select(member => (JsonNode?)member)]);

        _tokenValidator
            .Setup(v => v.ValidateAsync(jwt, It.IsAny<ValidationParameters>()))
            .Returns(new Func<string, ValidationParameters, Task<Result<JsonWebToken, JwtValidationError>>>(async (_, parameters) =>
            {
                await parameters.ResolveIssuerSigningKeys!(ClientId).ToArrayAsync();
                return await parameters.ValidateIssuer!(ClientId)
                    ? token
                    : new JwtValidationError(JwtError.InvalidToken, "Invalid issuer");
            }));

        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, ClientId))
            .ReturnsAsync(clientInfo);

        _replayCache
            .Setup(r => r.TryReserveAsync(It.IsAny<string>(), It.IsAny<DateTimeOffset>()))
            .ReturnsAsync(true);

        var endpointResolver = new Mock<IOidcEndpointResolver>();
        endpointResolver.Setup(r => r.Resolve(OidcEndpoints.Token)).Returns(new Uri(TokenEndpoint));
        var services = new ServiceCollection();
        services.AddScoped<IOidcEndpointResolver>(_ => endpointResolver.Object);

        var authenticator = new ClientSecretJwtAuthenticator(
            Mock.Of<ILogger<ClientSecretJwtAuthenticator>>(),
            _clock,
            _replayCache.Object,
            ClientSecretJwtServices.With(new ProfiledJwtValidator(_tokenValidator.Object), _clock, services),
            DefaultOidcOptions.Monitor());

        var result = await authenticator.TryAuthenticateClientAsync(Tenant, new ClientRequest
        {
            ClientAssertionType = ClientAssertionTypes.JwtBearer,
            ClientAssertion = jwt,
        }, _clientInfoProvider.Object);

        Assert.Equal(accepted, result.TryGetSuccess(out _));
    }

    [Fact]
    public async Task TryAuthenticateClientAsync_WithValidHS256Jwt_ShouldAuthenticate()
    {
        var jwtId = "unique-jwt-id-123";
        var expiresAt = _clock.GetUtcNow().AddMinutes(5);
        var jwt = SecretSignedAssertion;

        var clientInfo = new ClientInfo(ClientId)
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretJwt,
            ClientSecrets = [new ClientSecret { Value = ClientSecret }]
        };

        var token = CreateMockToken(ClientId, ClientId, [IssuerIdentifier], jwtId, expiresAt);

        _tokenValidator
            .Setup(v => v.ValidateAsync(jwt, It.IsAny<ValidationParameters>()))
            .Returns(new Func<string, ValidationParameters, Task<Result<JsonWebToken, JwtValidationError>>>(async (_, parameters) =>
            {
                // In the order the JWT validator runs them: the signing keys, then the issuer
                if (parameters.ResolveIssuerSigningKeys != null)
                    await parameters.ResolveIssuerSigningKeys(ClientId).ToArrayAsync();

                if (parameters.ValidateIssuer != null)
                {
                    var issuerValid = await parameters.ValidateIssuer(ClientId);
                    if (!issuerValid)
                        return new JwtValidationError(JwtError.InvalidToken, "Invalid issuer");
                }

                return token;
            }));

        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, ClientId))
            .ReturnsAsync(clientInfo);

        _replayCache
            .Setup(r => r.TryReserveAsync(SingleUseTokenKey.ClientAssertion(ClientId, jwtId), It.IsAny<DateTimeOffset>()))
            .ReturnsAsync(true);

        var request = new ClientRequest
        {
            ClientAssertionType = ClientAssertionTypes.JwtBearer,
            ClientAssertion = jwt
        };

        var result = await _authenticator.TryAuthenticateClientAsync(Tenant, request, _clientInfoProvider.Object);

        Assert.True(result.TryGetSuccess(out _));
        Assert.Equal(ClientId, result.GetSuccess().ClientId);

        _replayCache.Verify(r => r.TryReserveAsync(SingleUseTokenKey.ClientAssertion(ClientId, jwtId), It.IsAny<DateTimeOffset>()), Times.Once);
    }

    [Fact]
    public async Task TryAuthenticateClientAsync_WithMismatchedSigningAlg_ShouldReturnNull()
    {
        var jwt = SecretSignedAssertion;

        var clientInfo = new ClientInfo(ClientId)
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretJwt,
            TokenEndpointAuthSigningAlgorithm = SigningAlgorithms.HS384,
            ClientSecrets = [new ClientSecret { Value = ClientSecret }],
        };

        // CreateMockToken signs with HS256, which does not match the registered HS384.
        var token = CreateMockToken(ClientId, ClientId, [IssuerIdentifier], "jti", _clock.GetUtcNow().AddMinutes(5));

        _tokenValidator
            .Setup(v => v.ValidateAsync(jwt, It.IsAny<ValidationParameters>()))
            .Returns(new Func<string, ValidationParameters, Task<Result<JsonWebToken, JwtValidationError>>>(async (_, parameters) =>
            {
                if (parameters.ValidateIssuer != null)
                    await parameters.ValidateIssuer(ClientId);
                if (parameters.ResolveIssuerSigningKeys != null)
                    await parameters.ResolveIssuerSigningKeys(ClientId).ToArrayAsync();
                return token;
            }));

        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, ClientId))
            .ReturnsAsync(clientInfo);

        var request = new ClientRequest
        {
            ClientAssertionType = ClientAssertionTypes.JwtBearer,
            ClientAssertion = jwt,
        };

        var result = await _authenticator.TryAuthenticateClientAsync(Tenant, request, _clientInfoProvider.Object);

        Assert.False(result.TryGetSuccess(out _));
        _replayCache.Verify(
            r => r.TryReserveAsync(It.IsAny<string>(), It.IsAny<DateTimeOffset>()),
            Times.Never);
    }

    [Fact]
    public async Task TryAuthenticateClientAsync_WithMatchingSigningAlg_ShouldAuthenticate()
    {
        var jwtId = "unique-jwt-id-456";
        var jwt = SecretSignedAssertion;

        var clientInfo = new ClientInfo(ClientId)
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretJwt,
            TokenEndpointAuthSigningAlgorithm = SigningAlgorithms.HS256,
            ClientSecrets = [new ClientSecret { Value = ClientSecret }],
        };

        var token = CreateMockToken(ClientId, ClientId, [IssuerIdentifier], jwtId, _clock.GetUtcNow().AddMinutes(5));

        _tokenValidator
            .Setup(v => v.ValidateAsync(jwt, It.IsAny<ValidationParameters>()))
            .Returns(new Func<string, ValidationParameters, Task<Result<JsonWebToken, JwtValidationError>>>(async (_, parameters) =>
            {
                if (parameters.ValidateIssuer != null)
                    await parameters.ValidateIssuer(ClientId);
                if (parameters.ResolveIssuerSigningKeys != null)
                    await parameters.ResolveIssuerSigningKeys(ClientId).ToArrayAsync();
                return token;
            }));

        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, ClientId))
            .ReturnsAsync(clientInfo);

        _replayCache
            .Setup(r => r.TryReserveAsync(SingleUseTokenKey.ClientAssertion(ClientId, jwtId), It.IsAny<DateTimeOffset>()))
            .ReturnsAsync(true);

        var request = new ClientRequest
        {
            ClientAssertionType = ClientAssertionTypes.JwtBearer,
            ClientAssertion = jwt,
        };

        var result = await _authenticator.TryAuthenticateClientAsync(Tenant, request, _clientInfoProvider.Object);

        Assert.True(result.TryGetSuccess(out _));
        Assert.Equal(ClientId, result.GetSuccess().ClientId);
    }

    [Fact]
    public async Task TryAuthenticateClientAsync_WithInvalidJwt_ShouldReturnNull()
    {
        var jwt = SecretSignedAssertion;

        _tokenValidator
            .Setup(v => v.ValidateAsync(jwt, It.IsAny<ValidationParameters>()))
            .ReturnsAsync(new JwtValidationError(JwtError.InvalidToken, "Invalid signature"));

        var request = new ClientRequest
        {
            ClientAssertionType = ClientAssertionTypes.JwtBearer,
            ClientAssertion = jwt
        };

        var result = await _authenticator.TryAuthenticateClientAsync(Tenant, request, _clientInfoProvider.Object);

        Assert.False(result.TryGetSuccess(out _));
    }

    [Fact]
    public async Task TryAuthenticateClientAsync_WithWrongAuthMethod_ShouldReturnNull()
    {
        var jwt = SecretSignedAssertion;

        var clientInfo = new ClientInfo(ClientId)
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretBasic,
            ClientSecrets = [new ClientSecret { Value = ClientSecret }]
        };

        var token = CreateMockToken(ClientId, ClientId, [IssuerIdentifier], "jti", _clock.GetUtcNow().AddMinutes(5));

        _tokenValidator
            .Setup(v => v.ValidateAsync(jwt, It.IsAny<ValidationParameters>()))
            .Returns(new Func<string, ValidationParameters, Task<Result<JsonWebToken, JwtValidationError>>>(async (_, parameters) =>
            {
                // In the order the JWT validator runs them: the signing keys, then the issuer
                if (parameters.ResolveIssuerSigningKeys != null)
                    await parameters.ResolveIssuerSigningKeys(ClientId).ToArrayAsync();

                if (parameters.ValidateIssuer != null)
                {
                    var issuerValid = await parameters.ValidateIssuer(ClientId);
                    if (!issuerValid)
                        return new JwtValidationError(JwtError.InvalidToken, "Invalid issuer");
                }

                return token;
            }));

        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, ClientId))
            .ReturnsAsync(clientInfo);

        var request = new ClientRequest
        {
            ClientAssertionType = ClientAssertionTypes.JwtBearer,
            ClientAssertion = jwt
        };

        var result = await _authenticator.TryAuthenticateClientAsync(Tenant, request, _clientInfoProvider.Object);

        Assert.False(result.TryGetSuccess(out _));
    }

    [Fact]
    public async Task TryAuthenticateClientAsync_WithIssuerNotEqualSubject_ShouldReturnNull()
    {
        var jwt = SecretSignedAssertion;

        var clientInfo = new ClientInfo(ClientId)
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretJwt,
            ClientSecrets = [new ClientSecret { Value = ClientSecret }]
        };

        var token = CreateMockToken(ClientId, "different-subject", [IssuerIdentifier], "jti", _clock.GetUtcNow().AddMinutes(5));

        _tokenValidator
            .Setup(v => v.ValidateAsync(jwt, It.IsAny<ValidationParameters>()))
            .Returns(new Func<string, ValidationParameters, Task<Result<JsonWebToken, JwtValidationError>>>(async (_, parameters) =>
            {
                // In the order the JWT validator runs them: the signing keys, then the issuer
                if (parameters.ResolveIssuerSigningKeys != null)
                    await parameters.ResolveIssuerSigningKeys(ClientId).ToArrayAsync();

                if (parameters.ValidateIssuer != null)
                {
                    var issuerValid = await parameters.ValidateIssuer(ClientId);
                    if (!issuerValid)
                        return new JwtValidationError(JwtError.InvalidToken, "Invalid issuer");
                }

                return token;
            }));

        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, ClientId))
            .ReturnsAsync(clientInfo);

        var request = new ClientRequest
        {
            ClientAssertionType = ClientAssertionTypes.JwtBearer,
            ClientAssertion = jwt
        };

        var result = await _authenticator.TryAuthenticateClientAsync(Tenant, request, _clientInfoProvider.Object);

        Assert.False(result.TryGetSuccess(out _));
    }

    // OpenID Connect Core 1.0 section 9 makes jti REQUIRED: without it the assertion is replayable until it expires
    [Fact]
    public async Task TryAuthenticateClientAsync_WithoutJti_ShouldReturnNull()
    {
        var jwt = SecretSignedAssertion;

        var clientInfo = new ClientInfo(ClientId)
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretJwt,
            ClientSecrets = [new ClientSecret { Value = ClientSecret }]
        };

        var token = CreateMockToken(ClientId, ClientId, [IssuerIdentifier], null, _clock.GetUtcNow().AddMinutes(5));

        _tokenValidator
            .Setup(v => v.ValidateAsync(jwt, It.IsAny<ValidationParameters>()))
            .Returns(new Func<string, ValidationParameters, Task<Result<JsonWebToken, JwtValidationError>>>(async (_, parameters) =>
            {
                // In the order the JWT validator runs them: the signing keys, then the issuer
                if (parameters.ResolveIssuerSigningKeys != null)
                    await parameters.ResolveIssuerSigningKeys(ClientId).ToArrayAsync();

                if (parameters.ValidateIssuer != null)
                {
                    var issuerValid = await parameters.ValidateIssuer(ClientId);
                    if (!issuerValid)
                        return new JwtValidationError(JwtError.InvalidToken, "Invalid issuer");
                }

                return token;
            }));

        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, ClientId))
            .ReturnsAsync(clientInfo);

        var request = new ClientRequest
        {
            ClientAssertionType = ClientAssertionTypes.JwtBearer,
            ClientAssertion = jwt
        };

        var result = await _authenticator.TryAuthenticateClientAsync(Tenant, request, _clientInfoProvider.Object);

        Assert.False(result.TryGetSuccess(out _));

        _replayCache.Verify(r => r.TryReserveAsync(It.IsAny<string>(), It.IsAny<DateTimeOffset>()), Times.Never);
    }

    [Fact]
    public void ClientAuthenticationMethodsSupported_ShouldIncludeClientSecretJwt()
    {
        var supportedMethods = _authenticator.ClientAuthenticationMethodsSupported.ToArray();

        Assert.Contains(ClientAuthenticationMethods.ClientSecretJwt, supportedMethods);
        Assert.Single(supportedMethods);
    }

    private static JsonWebToken CreateMockToken(
        string issuer,
        string subject,
        string[] audiences,
        string? jwtId,
        DateTimeOffset expiresAt)
    {
        var payloadJson = new JsonObject
        {
            ["iss"] = issuer,
            ["sub"] = subject,
            ["aud"] = audiences.Length == 1 ? audiences[0] : string.Join(",", audiences),
            ["exp"] = expiresAt.ToUnixTimeSeconds()
        };

        if (jwtId != null)
        {
            payloadJson["jti"] = jwtId;
        }

        var headerJson = new JsonObject
        {
            ["alg"] = "HS256",
            ["typ"] = "JWT"
        };

        return new JsonWebToken
        {
            Header = new JsonWebTokenHeader(headerJson),
            Payload = new JsonWebTokenPayload(payloadJson)
        };
    }
}
