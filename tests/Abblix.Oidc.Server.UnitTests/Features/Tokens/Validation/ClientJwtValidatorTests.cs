// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common.Constants;
using System;
using System.Linq;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Tokens.Validation;
using Microsoft.Extensions.Logging;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Moq;
using Xunit;
using JsonWebKey = Abblix.Jwt.JsonWebKey;
using Abblix.Oidc.Server.Common.Configuration;
using Microsoft.Extensions.Options;
using Abblix.Oidc.Server.Features.MultiTenancy;

namespace Abblix.Oidc.Server.UnitTests.Features.Tokens.Validation;

public class ClientJwtValidatorTests
{
    private const string ValidClientId = TestConstants.DefaultClientId;
    private const string AnotherClientId = "client_456";
    private const string RequestUri = "https://auth.example.com/token";
    private static readonly string Issuer = TestConstants.DefaultIssuer.OriginalString;
    private const string ValidJwt = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJjbGllbnRfMTIzIn0.signature";

    private readonly Mock<IJsonWebTokenValidator> _tokenValidator;
    private readonly Mock<IClientInfoProvider> _clientInfoProvider;
    private readonly Mock<IClientKeysProvider> _clientKeysProvider;
    private readonly Mock<IAuthServiceKeysProvider> _serviceKeysProvider;
    private readonly JsonWebKey _serverDecryptionKey;
    private readonly JsonWebKey _serverSymmetricKey;
    private readonly ClientJwtValidator _validator;

    public ClientJwtValidatorTests()
    {
        var logger = new Mock<ILogger<ClientJwtValidator>>();
        var requestInfoProvider = new Mock<IRequestInfoProvider>(MockBehavior.Strict);
        _tokenValidator = new Mock<IJsonWebTokenValidator>(MockBehavior.Strict);
        _clientInfoProvider = new Mock<IClientInfoProvider>(MockBehavior.Strict);
        _clientKeysProvider = new Mock<IClientKeysProvider>(MockBehavior.Strict);
        _serviceKeysProvider = new Mock<IAuthServiceKeysProvider>(MockBehavior.Strict);

        _serverDecryptionKey = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Encryption) with { KeyId = "server-enc" };
        _serverSymmetricKey = new OctetJsonWebKey { KeyId = "service-tokens", KeyValue = new byte[32] };
        _serviceKeysProvider
            .Setup(p => p.GetEncryptionKeys(TestTenant.Matched, true))
            .Returns(new[] { _serverDecryptionKey, _serverSymmetricKey }.ToAsyncEnumerable());

        requestInfoProvider.Setup(p => p.RequestUri).Returns(new Uri(RequestUri));

        _validator = new ClientJwtValidator(
            logger.Object,
            requestInfoProvider.Object,
            new ProfiledJwtValidator(_tokenValidator.Object),
            _clientKeysProvider.Object,
            _serviceKeysProvider.Object,
            TimeProvider.System, Mock.Of<Abblix.Oidc.Server.Features.ClientInformation.IClientSecretEncryptor>());
    }

    // The request address carries whatever host the request names, so it would match a token signed for
    // another server; the issuer identifier is the audience (RFC 7519 section 4.1.3, RFC 9101 section 4).
    [Fact]
    public async Task ValidateAsync_TheRequestAddressAsAudience_IsRefused()
    {
        var token = CreateValidToken();
        var clientInfo = CreateClientInfo(ValidClientId);

        ValidationParameters? capturedParams = null;
        _tokenValidator
            .Setup(v => v.ValidateAsync(ValidJwt, It.IsAny<ValidationParameters>()))
            .Returns(async (string _, ValidationParameters p) =>
            {
                capturedParams = p;
                if (p.ValidateIssuer != null)
                    await p.ValidateIssuer(ValidClientId);
                return token;
            });

        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, ValidClientId))
            .ReturnsAsync(clientInfo);

        _clientKeysProvider
            .Setup(p => p.GetSigningKeys(clientInfo))
            .Returns(AsyncEnumerable.Empty<JsonWebKey>());

        await _validator.ValidateAsync(SingleIssuer.Tenant, null, _clientInfoProvider.Object, ValidJwt, TokenTypePolicy.CheckedByCaller, signingAlgorithms: null);

        Assert.NotNull(capturedParams);

        Assert.False(await capturedParams.ValidateAudience!([RequestUri]));
        Assert.True(await capturedParams.ValidateAudience([Issuer]));
    }

    [Fact]
    public async Task TheAlgorithmsTheCallerAdmits_ReachTheValidator()
    {
        ValidationParameters? capturedParams = null;
        _tokenValidator
            .Setup(v => v.ValidateAsync(ValidJwt, It.IsAny<ValidationParameters>()))
            .Callback((string _, ValidationParameters p) => capturedParams = p)
            .ReturnsAsync(new JwtValidationError(JwtError.InvalidAlgorithm, "refused by the stub"));
        var admitted = new System.Collections.Generic.HashSet<string>(StringComparer.Ordinal) { SigningAlgorithms.RS256 };

        await _validator.ValidateAsync(
            SingleIssuer.Tenant,
            null,
            _clientInfoProvider.Object,
            ValidJwt,
            TokenTypePolicy.CheckedByCaller,
            admitted);

        Assert.NotNull(capturedParams);
        Assert.Equal(admitted, capturedParams.AllowedSigningAlgorithms);
    }

    // OpenID Connect Core 1.0 section 10.1.1: an unfamiliar kid has the keys read again.
    [Fact]
    public async Task ValidateAsync_ReadsTheClientsKeysAgainOnlyForTheRefetch()
    {
        var clientInfo = CreateClientInfo(ValidClientId);
        _tokenValidator
            .Setup(v => v.ValidateAsync(ValidJwt, It.IsAny<ValidationParameters>()))
            .Returns(async (string _, ValidationParameters p) =>
            {
                await p.ResolveIssuerSigningKeys!(ValidClientId).ToArrayAsync();
                await p.RefetchIssuerSigningKeys!(ValidClientId).ToArrayAsync();
                return CreateValidToken();
            });
        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, ValidClientId))
            .ReturnsAsync(clientInfo);
        _clientKeysProvider
            .Setup(p => p.GetSigningKeys(clientInfo, It.IsAny<bool>()))
            .Returns(AsyncEnumerable.Empty<JsonWebKey>());

        await _validator.ValidateAsync(SingleIssuer.Tenant, null, _clientInfoProvider.Object, ValidJwt, TokenTypePolicy.CheckedByCaller, signingAlgorithms: null);

        _clientKeysProvider.Verify(p => p.GetSigningKeys(clientInfo, false), Times.Once);
        _clientKeysProvider.Verify(p => p.GetSigningKeys(clientInfo, true), Times.Once);
    }

    [Fact]
    public async Task ValidateAsync_PassesTheAcceptedTokenTypes()
    {
        var accepted = TokenTypePolicy.Exactly(JsonWebTokenTypes.ClientAuthentication);
        var clientInfo = CreateClientInfo(ValidClientId);

        ValidationParameters? capturedParams = null;
        _tokenValidator
            .Setup(v => v.ValidateAsync(ValidJwt, It.IsAny<ValidationParameters>()))
            .Returns(async (string _, ValidationParameters p) =>
            {
                capturedParams = p;
                if (p.ValidateIssuer != null)
                    await p.ValidateIssuer(ValidClientId);
                return CreateValidToken();
            });

        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, ValidClientId))
            .ReturnsAsync(clientInfo);

        _clientKeysProvider
            .Setup(p => p.GetSigningKeys(clientInfo))
            .Returns(AsyncEnumerable.Empty<JsonWebKey>());

        await _validator.ValidateAsync(SingleIssuer.Tenant, null, _clientInfoProvider.Object, ValidJwt, accepted, signingAlgorithms: null);

        Assert.NotNull(capturedParams);
        Assert.Same(accepted, capturedParams.TokenTypes);
    }

    // RFC 9101 section 4: aud "should be" the issuer of the authorization server.
    [Fact]
    public async Task ValidateAsync_WithIssuerAsAudience_ShouldReturnSuccess()
    {
        var token = CreateValidToken();
        var clientInfo = CreateClientInfo(ValidClientId);

        ValidationParameters? capturedParams = null;
        _tokenValidator
            .Setup(v => v.ValidateAsync(ValidJwt, It.IsAny<ValidationParameters>()))
            .Returns(async (string _, ValidationParameters p) =>
            {
                capturedParams = p;
                if (p.ValidateIssuer != null)
                    await p.ValidateIssuer(ValidClientId);
                return token;
            });

        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, ValidClientId))
            .ReturnsAsync(clientInfo);

        _clientKeysProvider
            .Setup(p => p.GetSigningKeys(clientInfo))
            .Returns(AsyncEnumerable.Empty<JsonWebKey>());

        await _validator.ValidateAsync(SingleIssuer.Tenant, null, _clientInfoProvider.Object, ValidJwt, TokenTypePolicy.CheckedByCaller, signingAlgorithms: null);

        Assert.NotNull(capturedParams);

        var audienceValidationResult = await capturedParams.ValidateAudience!([Issuer]);
        Assert.True(audienceValidationResult);
    }

    [Fact]
    public async Task ValidateAsync_WithNonMatchingAudience_ShouldRejectToken()
    {
        const string wrongAudience = "https://different-server.com/token";

        ValidationParameters? capturedParams = null;
        _tokenValidator
            .Setup(v => v.ValidateAsync(ValidJwt, It.IsAny<ValidationParameters>()))
            .Returns(async (string _, ValidationParameters p) =>
            {
                capturedParams = p;
                if (p.ValidateIssuer != null)
                    await p.ValidateIssuer(ValidClientId);
                return new JwtValidationError(JwtError.InvalidToken, "Invalid audience");
            });

        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, ValidClientId))
            .ReturnsAsync(CreateClientInfo(ValidClientId));

        _clientKeysProvider
            .Setup(p => p.GetSigningKeys(It.IsAny<ClientInfo>()))
            .Returns(AsyncEnumerable.Empty<JsonWebKey>());

        await _validator.ValidateAsync(SingleIssuer.Tenant, null, _clientInfoProvider.Object, ValidJwt, TokenTypePolicy.CheckedByCaller, signingAlgorithms: null);

        Assert.NotNull(capturedParams);

        var audienceValidationResult = await capturedParams.ValidateAudience!([wrongAudience]);
        Assert.False(audienceValidationResult);
    }

    // RFC 7519 section 4.1.3 compares StringOrURI values as written.
    [Theory]
    [InlineData("https://AUTH.example.com")]
    [InlineData("HTTPS://auth.example.com")]
    [InlineData("https://auth.example.com:443")]
    [InlineData("https://auth.example.com/")]
    public async Task ValidateAsync_TheIssuerSpelledOtherwise_IsRefused(string audience)
    {
        ValidationParameters? capturedParams = null;
        _tokenValidator
            .Setup(v => v.ValidateAsync(ValidJwt, It.IsAny<ValidationParameters>()))
            .Callback<string, ValidationParameters>((_, p) => capturedParams = p)
            .ReturnsAsync(new JwtValidationError(JwtError.InvalidToken, "Invalid audience"));

        await _validator.ValidateAsync(SingleIssuer.Tenant, null, _clientInfoProvider.Object, ValidJwt, TokenTypePolicy.CheckedByCaller, signingAlgorithms: null);

        Assert.False(await capturedParams!.ValidateAudience!([audience]));
        Assert.True(await capturedParams.ValidateAudience([Issuer]));
    }

    [Fact]
    public async Task ValidateAsync_WithMultipleAudiencesOneMatching_ShouldReturnSuccess()
    {
        var audiences = new[] { "https://other.com", Issuer, "https://another.com" };
        var token = CreateValidToken();
        var clientInfo = CreateClientInfo(ValidClientId);

        ValidationParameters? capturedParams = null;
        _tokenValidator
            .Setup(v => v.ValidateAsync(ValidJwt, It.IsAny<ValidationParameters>()))
            .Returns(async (string _, ValidationParameters p) =>
            {
                capturedParams = p;
                if (p.ValidateIssuer != null)
                    await p.ValidateIssuer(ValidClientId);
                return token;
            });

        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, ValidClientId))
            .ReturnsAsync(clientInfo);

        _clientKeysProvider
            .Setup(p => p.GetSigningKeys(clientInfo))
            .Returns(AsyncEnumerable.Empty<JsonWebKey>());

        await _validator.ValidateAsync(SingleIssuer.Tenant, null, _clientInfoProvider.Object, ValidJwt, TokenTypePolicy.CheckedByCaller, signingAlgorithms: null);

        Assert.NotNull(capturedParams);

        var audienceValidationResult = await capturedParams.ValidateAudience!(audiences);
        Assert.True(audienceValidationResult);
    }

    [Fact]
    public async Task ValidateAsync_WithEmptyAudience_ShouldRejectToken()
    {
        ValidationParameters? capturedParams = null;
        _tokenValidator
            .Setup(v => v.ValidateAsync(ValidJwt, It.IsAny<ValidationParameters>()))
            .Returns(async (string _, ValidationParameters p) =>
            {
                capturedParams = p;
                if (p.ValidateIssuer != null)
                    await p.ValidateIssuer(ValidClientId);
                return new JwtValidationError(JwtError.InvalidToken, "Audience is empty");
            });

        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, ValidClientId))
            .ReturnsAsync(CreateClientInfo(ValidClientId));

        _clientKeysProvider
            .Setup(p => p.GetSigningKeys(It.IsAny<ClientInfo>()))
            .Returns(AsyncEnumerable.Empty<JsonWebKey>());

        await _validator.ValidateAsync(SingleIssuer.Tenant, null, _clientInfoProvider.Object, ValidJwt, TokenTypePolicy.CheckedByCaller, signingAlgorithms: null);

        Assert.NotNull(capturedParams);

        var audienceValidationResult = await capturedParams.ValidateAudience!([]);
        Assert.False(audienceValidationResult);
    }

    [Fact]
    public async Task ValidateAsync_WithValidIssuer_ShouldReturnSuccessAndClientInfo()
    {
        var token = CreateValidToken();
        var clientInfo = CreateClientInfo(ValidClientId);

        ValidationParameters? capturedParams = null;
        _tokenValidator
            .Setup(v => v.ValidateAsync(ValidJwt, It.IsAny<ValidationParameters>()))
            .Returns(async (string _, ValidationParameters p) =>
            {
                capturedParams = p;
                // Simulate the validator calling ValidateIssuer
                await p.ValidateIssuer!(ValidClientId);
                return token;
            });

        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, ValidClientId))
            .ReturnsAsync(clientInfo);

        _clientKeysProvider
            .Setup(p => p.GetSigningKeys(clientInfo))
            .Returns(AsyncEnumerable.Empty<JsonWebKey>());

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, null, _clientInfoProvider.Object, ValidJwt, TokenTypePolicy.CheckedByCaller, signingAlgorithms: null);

        Assert.True(result.TryGetSuccess(out var validToken));
        Assert.Same(clientInfo, validToken.Client);
        Assert.NotNull(capturedParams);

        var issuerValidationResult = await capturedParams.ValidateIssuer!(ValidClientId);
        Assert.True(issuerValidationResult);
    }

    [Fact]
    public async Task ValidateAsync_WithUnknownIssuer_ShouldRejectToken()
    {
        const string unknownIssuer = "unknown_client";

        ValidationParameters? capturedParams = null;
        _tokenValidator
            .Setup(v => v.ValidateAsync(ValidJwt, It.IsAny<ValidationParameters>()))
            .Returns(async (string _, ValidationParameters p) =>
            {
                capturedParams = p;
                if (p.ValidateIssuer != null)
                    await p.ValidateIssuer(unknownIssuer);
                return new JwtValidationError(JwtError.InvalidToken, "Unknown issuer");
            });

        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, unknownIssuer))
            .ReturnsAsync(ClientAbsence.Unknown);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, null, _clientInfoProvider.Object, ValidJwt, TokenTypePolicy.CheckedByCaller, signingAlgorithms: null);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(JwtError.InvalidToken, error.Error);
        Assert.NotNull(capturedParams);

        var issuerValidationResult = await capturedParams.ValidateIssuer!(unknownIssuer);
        Assert.False(issuerValidationResult);
    }

    [Fact]
    public async Task ValidateAsync_WithDifferentIssuerAfterClientInfoSet_ShouldReturnFalse()
    {
        var token = CreateValidToken();
        var clientInfo = CreateClientInfo(ValidClientId);

        _tokenValidator
            .Setup(v => v.ValidateAsync(ValidJwt, It.IsAny<ValidationParameters>()))
            .Returns(async (string _, ValidationParameters p) =>
            {
                // Simulate the validator calling ValidateIssuer
                await p.ValidateIssuer!(ValidClientId);
                return token;
            });

        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, ValidClientId))
            .ReturnsAsync(clientInfo);

        _clientKeysProvider
            .Setup(p => p.GetSigningKeys(clientInfo))
            .Returns(AsyncEnumerable.Empty<JsonWebKey>());

        await _validator.ValidateAsync(SingleIssuer.Tenant, null, _clientInfoProvider.Object, ValidJwt, TokenTypePolicy.CheckedByCaller, signingAlgorithms: null);

        ValidationParameters? capturedParams = null;
        _tokenValidator
            .Setup(v => v.ValidateAsync(ValidJwt, It.IsAny<ValidationParameters>()))
            .Returns(async (string _, ValidationParameters p) =>
            {
                capturedParams = p;
                if (p.ValidateIssuer != null)
                    await p.ValidateIssuer(ValidClientId);
                return token;
            });

        await _validator.ValidateAsync(SingleIssuer.Tenant, null, _clientInfoProvider.Object, ValidJwt, TokenTypePolicy.CheckedByCaller, signingAlgorithms: null);
        Assert.NotNull(capturedParams);

        // Second call with different issuer should return false (already looked up different client)
        var result = await capturedParams.ValidateIssuer!(AnotherClientId);
        Assert.False(result);
    }

    [Fact]
    public async Task ValidateAsync_WithSameIssuerMultipleTimes_ShouldReturnSuccess()
    {
        var token = CreateValidToken();
        var clientInfo = CreateClientInfo(ValidClientId);

        _tokenValidator
            .Setup(v => v.ValidateAsync(ValidJwt, It.IsAny<ValidationParameters>()))
            .Returns(async (string _, ValidationParameters p) =>
            {
                // Simulate the validator calling ValidateIssuer
                await p.ValidateIssuer!(ValidClientId);
                return token;
            });

        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, ValidClientId))
            .ReturnsAsync(clientInfo);

        _clientKeysProvider
            .Setup(p => p.GetSigningKeys(clientInfo))
            .Returns(AsyncEnumerable.Empty<JsonWebKey>());

        var result1 = await _validator.ValidateAsync(SingleIssuer.Tenant, null, _clientInfoProvider.Object, ValidJwt, TokenTypePolicy.CheckedByCaller, signingAlgorithms: null);
        var result2 = await _validator.ValidateAsync(SingleIssuer.Tenant, null, _clientInfoProvider.Object, ValidJwt, TokenTypePolicy.CheckedByCaller, signingAlgorithms: null);

        Assert.True(result1.TryGetSuccess(out var validToken1));
        Assert.True(result2.TryGetSuccess(out var validToken2));
        Assert.Same(clientInfo, validToken1.Client);
        Assert.Same(clientInfo, validToken2.Client);

        // Each ValidateAsync has its own ValidationContext: duplicate lookups are stopped within one, not across.
        _clientInfoProvider.Verify(p => p.FindClientAsync(TestTenant.Matched, ValidClientId), Times.Exactly(2));
    }

    [Fact]
    public async Task ValidateAsync_WhenClientCannotBeDetermined_ShouldReturnFailure()
    {
        // ValidateIssuer is not invoked and the token carries no client_id, so no client is resolved.
        var token = CreateValidToken();
        Assert.Null(token.Payload.ClientId);

        _tokenValidator
            .Setup(v => v.ValidateAsync(ValidJwt, It.IsAny<ValidationParameters>()))
            .ReturnsAsync(token);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, null, _clientInfoProvider.Object, ValidJwt, TokenTypePolicy.CheckedByCaller, signingAlgorithms: null);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(JwtError.InvalidToken, error.Error);
    }

    // OpenID Connect Core 1.0 section 6.1 asks a request object for iss only "If signed".
    [Theory]
    [InlineData(SigningAlgorithms.None, true)]
    [InlineData(SigningAlgorithms.RS256, false)]
    public async Task ValidateAsync_ATokenNamingNoClient_SpeaksForTheNamedClientOnlyUnsecured(
        string algorithm,
        bool served)
    {
        var token = CreateValidToken();
        token.Header.Algorithm = algorithm;
        token.Payload.Issuer = null;
        var namedClient = CreateClientInfo(ValidClientId);
        _tokenValidator
            .Setup(v => v.ValidateAsync(ValidJwt, It.IsAny<ValidationParameters>()))
            .ReturnsAsync(token);

        var result = await _validator.ValidateAsync(
            SingleIssuer.Tenant, namedClient, _clientInfoProvider.Object, ValidJwt, TokenTypePolicy.CheckedByCaller, signingAlgorithms: null);

        Assert.Equal(served, result.TryGetSuccess(out var valid));
        if (served)
            Assert.Same(namedClient, valid!.Client);
    }

    [Fact]
    public async Task ValidateAsync_AnUnsecuredTokenNamingAnUnknownClient_IsNotAttributedToTheNamedClient()
    {
        const string unknownClientId = "ghost";
        var token = CreateValidToken();
        token.Header.Algorithm = SigningAlgorithms.None;
        token.Payload.Issuer = null;
        token.Payload.ClientId = unknownClientId;
        _tokenValidator
            .Setup(v => v.ValidateAsync(ValidJwt, It.IsAny<ValidationParameters>()))
            .ReturnsAsync(token);
        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, unknownClientId))
            .ReturnsAsync(ClientAbsence.Unknown);

        var result = await _validator.ValidateAsync(
            SingleIssuer.Tenant, CreateClientInfo(ValidClientId), _clientInfoProvider.Object, ValidJwt, TokenTypePolicy.CheckedByCaller, signingAlgorithms: null);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(JwtError.InvalidToken, error.Error);
    }

    [Fact]
    public async Task ValidateAsync_ShouldResolveSigningKeysFromClientKeysProvider()
    {
        var signingKey1 = new RsaJsonWebKey { KeyId = "client_key1", Algorithm = SigningAlgorithms.RS256 };
        var signingKey2 = new RsaJsonWebKey { KeyId = "client_key2", Algorithm = SigningAlgorithms.RS256 };
        var signingKeys = new[] { signingKey1, signingKey2 };

        var token = CreateValidToken();
        var clientInfo = CreateClientInfo(ValidClientId);

        ValidationParameters? capturedParams = null;
        _tokenValidator
            .Setup(v => v.ValidateAsync(ValidJwt, It.IsAny<ValidationParameters>()))
            .Returns(async (string _, ValidationParameters p) =>
            {
                capturedParams = p;
                // Simulate the validator calling ValidateIssuer
                if (p.ValidateIssuer != null)
                    await p.ValidateIssuer(ValidClientId);
                return token;
            });

        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, ValidClientId))
            .ReturnsAsync(clientInfo);

        _clientKeysProvider
            .Setup(p => p.GetSigningKeys(clientInfo))
            .Returns(signingKeys.ToAsyncEnumerable());

        await _validator.ValidateAsync(SingleIssuer.Tenant, null, _clientInfoProvider.Object, ValidJwt, TokenTypePolicy.CheckedByCaller, signingAlgorithms: null);

        Assert.NotNull(capturedParams);
        var resolvedKeys = await capturedParams.ResolveIssuerSigningKeys!(ValidClientId).ToArrayAsync(TestContext.Current.CancellationToken);
        Assert.Equal(signingKeys.Length, resolvedKeys.Length);

        _clientKeysProvider.Verify(p => p.GetSigningKeys(clientInfo), Times.Once);
    }

    [Fact]
    public async Task ValidateAsync_WithNoSigningKeys_ShouldReturnEmptyKeyCollection()
    {
        var token = CreateValidToken();
        var clientInfo = CreateClientInfo(ValidClientId);

        ValidationParameters? capturedParams = null;
        _tokenValidator
            .Setup(v => v.ValidateAsync(ValidJwt, It.IsAny<ValidationParameters>()))
            .Returns(async (string _, ValidationParameters p) =>
            {
                capturedParams = p;
                if (p.ValidateIssuer != null)
                    await p.ValidateIssuer(ValidClientId);
                return token;
            });

        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, ValidClientId))
            .ReturnsAsync(clientInfo);

        _clientKeysProvider
            .Setup(p => p.GetSigningKeys(clientInfo))
            .Returns(AsyncEnumerable.Empty<JsonWebKey>());

        await _validator.ValidateAsync(SingleIssuer.Tenant, null, _clientInfoProvider.Object, ValidJwt, TokenTypePolicy.CheckedByCaller, signingAlgorithms: null);

        Assert.NotNull(capturedParams);
        var resolvedKeys = await capturedParams.ResolveIssuerSigningKeys!(ValidClientId).ToArrayAsync(TestContext.Current.CancellationToken);
        Assert.Empty(resolvedKeys);
    }

    [Fact]
    public async Task ValidateAsync_WithInvalidIssuerInKeyResolution_ShouldReturnEmptyKeyCollection()
    {
        const string unknownIssuer = "unknown_client";

        ValidationParameters? capturedParams = null;
        _tokenValidator
            .Setup(v => v.ValidateAsync(ValidJwt, It.IsAny<ValidationParameters>()))
            .Returns(async (string _, ValidationParameters p) =>
            {
                capturedParams = p;
                if (p.ValidateIssuer != null)
                    await p.ValidateIssuer(unknownIssuer);
                return new JwtValidationError(JwtError.InvalidToken, "Unknown issuer");
            });

        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, unknownIssuer))
            .ReturnsAsync(ClientAbsence.Unknown);

        await _validator.ValidateAsync(SingleIssuer.Tenant, null, _clientInfoProvider.Object, ValidJwt, TokenTypePolicy.CheckedByCaller, signingAlgorithms: null);

        Assert.NotNull(capturedParams);
        var resolvedKeys = await capturedParams.ResolveIssuerSigningKeys!(unknownIssuer).ToArrayAsync(TestContext.Current.CancellationToken);
        Assert.Empty(resolvedKeys);

        _clientKeysProvider.Verify(p => p.GetSigningKeys(It.IsAny<ClientInfo>()), Times.Never);
    }

    [Fact]
    public async Task ValidateAsync_ShouldResolveServerDecryptionKeys()
    {
        var token = CreateValidToken();
        var clientInfo = CreateClientInfo(ValidClientId);

        ValidationParameters? capturedParams = null;
        _tokenValidator
            .Setup(v => v.ValidateAsync(ValidJwt, It.IsAny<ValidationParameters>()))
            .Returns(async (string _, ValidationParameters p) =>
            {
                capturedParams = p;
                if (p.ValidateIssuer != null)
                    await p.ValidateIssuer(ValidClientId);
                return token;
            });

        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, ValidClientId))
            .ReturnsAsync(clientInfo);

        _clientKeysProvider
            .Setup(p => p.GetSigningKeys(clientInfo))
            .Returns(AsyncEnumerable.Empty<JsonWebKey>());

        await _validator.ValidateAsync(SingleIssuer.Tenant, null, _clientInfoProvider.Object, ValidJwt, TokenTypePolicy.CheckedByCaller, signingAlgorithms: null);

        Assert.NotNull(capturedParams);
        Assert.NotNull(capturedParams.ResolveTokenDecryptionKeys);
        var decryptionKeys = await capturedParams.ResolveTokenDecryptionKeys(string.Empty)
            .ToArrayAsync(TestContext.Current.CancellationToken);
        Assert.Contains(_serverDecryptionKey, decryptionKeys);

        // A symmetric server key is published to no client (OpenID Connect Discovery 1.0 section 3, jwks_uri), so
        // nothing a client encrypts is opened with it and discovery lists no algorithm for it
        Assert.DoesNotContain(_serverSymmetricKey, decryptionKeys);
    }

    [Fact]
    public async Task ValidateAsync_WithoutOptions_ShouldUseDefaultOptions()
    {
        var token = CreateValidToken();
        var clientInfo = CreateClientInfo(ValidClientId);

        ValidationParameters? capturedParams = null;
        _tokenValidator
            .Setup(v => v.ValidateAsync(ValidJwt, It.IsAny<ValidationParameters>()))
            .Returns(async (string _, ValidationParameters p) =>
            {
                capturedParams = p;
                if (p.ValidateIssuer != null)
                    await p.ValidateIssuer(ValidClientId);
                return token;
            });

        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, ValidClientId))
            .ReturnsAsync(clientInfo);

        _clientKeysProvider
            .Setup(p => p.GetSigningKeys(clientInfo))
            .Returns(AsyncEnumerable.Empty<JsonWebKey>());

        await _validator.ValidateAsync(SingleIssuer.Tenant, null, _clientInfoProvider.Object, ValidJwt, TokenTypePolicy.CheckedByCaller, signingAlgorithms: null);

        Assert.NotNull(capturedParams);
        Assert.Equal(ValidationOptions.Default, capturedParams.Options);
    }

    [Fact]
    public async Task ValidateAsync_WithCustomOptions_ShouldApplyOptions()
    {
        const ValidationOptions customOptions = ValidationOptions.ValidateIssuer | ValidationOptions.ValidateLifetime;

        var token = CreateValidToken();
        var clientInfo = CreateClientInfo(ValidClientId);

        ValidationParameters? capturedParams = null;
        _tokenValidator
            .Setup(v => v.ValidateAsync(ValidJwt, It.IsAny<ValidationParameters>()))
            .Returns(async (string _, ValidationParameters p) =>
            {
                capturedParams = p;
                if (p.ValidateIssuer != null)
                    await p.ValidateIssuer(ValidClientId);
                return token;
            });

        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, ValidClientId))
            .ReturnsAsync(clientInfo);

        _clientKeysProvider
            .Setup(p => p.GetSigningKeys(clientInfo))
            .Returns(AsyncEnumerable.Empty<JsonWebKey>());

        await _validator.ValidateAsync(SingleIssuer.Tenant, null, _clientInfoProvider.Object, ValidJwt, TokenTypePolicy.CheckedByCaller, signingAlgorithms: null, customOptions);

        Assert.NotNull(capturedParams);
        Assert.Equal(customOptions, capturedParams.Options);
    }

    [Fact]
    public async Task ValidateAsync_WithValidClientJwt_ShouldReturnValidTokenAndClientInfo()
    {
        var token = CreateValidToken();
        var clientInfo = CreateClientInfo(ValidClientId);

        _tokenValidator
            .Setup(v => v.ValidateAsync(ValidJwt, It.IsAny<ValidationParameters>()))
            .Returns(async (string _, ValidationParameters p) =>
            {
                // Simulate the validator calling ValidateIssuer
                await p.ValidateIssuer!(ValidClientId);
                return token;
            });

        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, ValidClientId))
            .ReturnsAsync(clientInfo);

        _clientKeysProvider
            .Setup(p => p.GetSigningKeys(clientInfo))
            .Returns(AsyncEnumerable.Empty<JsonWebKey>());

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, null, _clientInfoProvider.Object, ValidJwt, TokenTypePolicy.CheckedByCaller, signingAlgorithms: null);

        Assert.True(result.TryGetSuccess(out var validToken));
        Assert.Same(token, validToken.Token);
        Assert.Same(clientInfo, validToken.Client);

        _tokenValidator.Verify(v => v.ValidateAsync(ValidJwt, It.IsAny<ValidationParameters>()), Times.Once);
        _clientInfoProvider.Verify(p => p.FindClientAsync(TestTenant.Matched, ValidClientId), Times.Once);
    }

    [Fact]
    public async Task ValidateAsync_WithInvalidSignature_ShouldReturnError()
    {
        _tokenValidator
            .Setup(v => v.ValidateAsync(ValidJwt, It.IsAny<ValidationParameters>()))
            .ReturnsAsync(new JwtValidationError(JwtError.InvalidToken, "Invalid signature"));

        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, ValidClientId))
            .ReturnsAsync(CreateClientInfo(ValidClientId));

        _clientKeysProvider
            .Setup(p => p.GetSigningKeys(It.IsAny<ClientInfo>()))
            .Returns(AsyncEnumerable.Empty<JsonWebKey>());

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, null, _clientInfoProvider.Object, ValidJwt, TokenTypePolicy.CheckedByCaller, signingAlgorithms: null);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(JwtError.InvalidToken, error.Error);
    }

    [Fact]
    public async Task ValidateAsync_WithExpiredToken_ShouldReturnError()
    {
        _tokenValidator
            .Setup(v => v.ValidateAsync(ValidJwt, It.IsAny<ValidationParameters>()))
            .ReturnsAsync(new JwtValidationError(JwtError.InvalidToken, "Token expired"));

        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, ValidClientId))
            .ReturnsAsync(CreateClientInfo(ValidClientId));

        _clientKeysProvider
            .Setup(p => p.GetSigningKeys(It.IsAny<ClientInfo>()))
            .Returns(AsyncEnumerable.Empty<JsonWebKey>());

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, null, _clientInfoProvider.Object, ValidJwt, TokenTypePolicy.CheckedByCaller, signingAlgorithms: null);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(JwtError.InvalidToken, error.Error);
    }

    [Fact]
    public async Task ValidateAsync_ShouldConfigureAllValidationParameters()
    {
        var token = CreateValidToken();
        var clientInfo = CreateClientInfo(ValidClientId);

        ValidationParameters? capturedParams = null;
        _tokenValidator
            .Setup(v => v.ValidateAsync(ValidJwt, It.IsAny<ValidationParameters>()))
            .Returns(async (string _, ValidationParameters p) =>
            {
                capturedParams = p;
                if (p.ValidateIssuer != null)
                    await p.ValidateIssuer(ValidClientId);
                return token;
            });

        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, ValidClientId))
            .ReturnsAsync(clientInfo);

        _clientKeysProvider
            .Setup(p => p.GetSigningKeys(clientInfo))
            .Returns(AsyncEnumerable.Empty<JsonWebKey>());

        await _validator.ValidateAsync(SingleIssuer.Tenant, null, _clientInfoProvider.Object, ValidJwt, TokenTypePolicy.CheckedByCaller, signingAlgorithms: null);

        Assert.NotNull(capturedParams);
        Assert.NotNull(capturedParams.ValidateIssuer);
        Assert.NotNull(capturedParams.ValidateAudience);
        Assert.NotNull(capturedParams.ResolveIssuerSigningKeys);
        Assert.Equal(ValidationOptions.Default, capturedParams.Options);
    }

    [Fact]
    public async Task ValidateAsync_ShouldDelegateToUnderlyingValidator()
    {
        var expectedToken = CreateValidToken();
        var clientInfo = CreateClientInfo(ValidClientId);

        _tokenValidator
            .Setup(v => v.ValidateAsync(ValidJwt, It.IsAny<ValidationParameters>()))
            .Returns(async (string _, ValidationParameters p) =>
            {
                if (p.ValidateIssuer != null)
                    await p.ValidateIssuer(ValidClientId);
                return expectedToken;
            });

        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, ValidClientId))
            .ReturnsAsync(clientInfo);

        _clientKeysProvider
            .Setup(p => p.GetSigningKeys(clientInfo))
            .Returns(AsyncEnumerable.Empty<JsonWebKey>());

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, null, _clientInfoProvider.Object, ValidJwt, TokenTypePolicy.CheckedByCaller, signingAlgorithms: null);

        Assert.True(result.TryGetSuccess(out _));
        _tokenValidator.Verify(v => v.ValidateAsync(ValidJwt, It.IsAny<ValidationParameters>()), Times.Once);
    }

    private static JsonWebToken CreateValidToken()
    {
        return new JsonWebToken
        {
            Header =
            {
                Algorithm = SigningAlgorithms.RS256,
            },
            Payload =
            {
                Issuer = ValidClientId,
                Audiences = [Issuer],
                Subject = ValidClientId,
                IssuedAt = TimeProvider.System.GetUtcNow(),
                ExpiresAt = TimeProvider.System.GetUtcNow().AddMinutes(5),
                NotBefore = TimeProvider.System.GetUtcNow(),
            }
        };
    }

    private static ClientInfo CreateClientInfo(string clientId)
    {
        return new ClientInfo(clientId)
        {
            ClientSecrets = [],
        };
    }

    // FAPI 1.0 Part 2 section 8.6: "PS256 or ES256".
    [Theory]
    [InlineData(ClientSecurityProfile.Fapi1Advanced, SigningAlgorithms.RS256, false)]
    [InlineData(ClientSecurityProfile.Fapi1Advanced, SigningAlgorithms.PS256, true)]
    [InlineData(ClientSecurityProfile.Fapi1Advanced, SigningAlgorithms.ES256, true)]
    [InlineData(ClientSecurityProfile.Fapi2, SigningAlgorithms.RS256, false)]
    [InlineData(ClientSecurityProfile.Fapi2, SigningAlgorithms.ES256, true)]
    [InlineData(null, SigningAlgorithms.RS256, true)]
    public async Task ValidateAsync_TheClientsProfile_DecidesTheSignatureAlgorithm(
        ClientSecurityProfile? profile, string algorithm, bool accepted)
    {
        var token = CreateValidToken();
        token.Header.Algorithm = algorithm;
        var clientInfo = CreateClientInfo(ValidClientId);
        clientInfo.SecurityProfile = profile;

        _tokenValidator
            .Setup(v => v.ValidateAsync(ValidJwt, It.IsAny<ValidationParameters>()))
            .Returns(async (string _, ValidationParameters p) =>
            {
                await p.ValidateIssuer!(ValidClientId);
                return token;
            });
        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, ValidClientId))
            .ReturnsAsync(clientInfo);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, null, _clientInfoProvider.Object, ValidJwt, TokenTypePolicy.CheckedByCaller, signingAlgorithms: null);

        Assert.Equal(accepted, result.TryGetSuccess(out _));
    }

    [Theory]
    [InlineData(ClientSecurityProfile.Fapi1Advanced, EncryptionAlgorithms.KeyManagement.Rsa1_5, false)]
    [InlineData(ClientSecurityProfile.Fapi1Advanced, EncryptionAlgorithms.KeyManagement.RsaOaep256, true)]
    [InlineData(null, EncryptionAlgorithms.KeyManagement.Rsa1_5, true)]
    public async Task ValidateAsync_TheClientsProfile_DecidesTheKeyManagementAlgorithm(
        ClientSecurityProfile? profile, string keyManagement, bool accepted)
    {
        const string jwe = "header.key.iv.ciphertext.tag";
        var token = CreateValidToken();
        token.Header.Algorithm = SigningAlgorithms.PS256;
        var clientInfo = CreateClientInfo(ValidClientId);
        clientInfo.SecurityProfile = profile;

        // The validator reports each JWE layer's key management algorithm before decrypting it, as the real one does
        _tokenValidator
            .Setup(v => v.ValidateAsync(jwe, It.IsAny<ValidationParameters>()))
            .Returns(async (string _, ValidationParameters p) =>
            {
                if (!p.ValidateKeyManagementAlgorithm!(keyManagement))
                    return new JwtValidationError(JwtError.InvalidToken, "refused");

                await p.ValidateIssuer!(ValidClientId);
                return token;
            });
        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, ValidClientId))
            .ReturnsAsync(clientInfo);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, null, _clientInfoProvider.Object, jwe, TokenTypePolicy.CheckedByCaller, signingAlgorithms: null);

        Assert.Equal(accepted, result.TryGetSuccess(out _));
    }

    [Theory]
    [InlineData(EncryptionAlgorithms.KeyManagement.Rsa1_5, false)]
    [InlineData(EncryptionAlgorithms.KeyManagement.RsaOaep256, true)]
    public async Task ValidateAsync_TheTenantsProfile_JudgesEachLayerBeforeDecryption(string keyManagement, bool admitted)
    {
        ValidationParameters? parameters = null;
        _tokenValidator
            .Setup(v => v.ValidateAsync(ValidJwt, It.IsAny<ValidationParameters>()))
            .Returns((string _, ValidationParameters p) =>
            {
                parameters = p;
                return Task.FromResult<Abblix.Utils.Result<JsonWebToken, JwtValidationError>>(
                    new JwtValidationError(JwtError.InvalidToken, "not under test"));
            });
        var tenant = new TestIssuer { DefaultSecurityProfile = ClientSecurityProfile.Fapi1Advanced }.ToTenant();

        await _validator.ValidateAsync(tenant, null, _clientInfoProvider.Object, ValidJwt, TokenTypePolicy.CheckedByCaller, signingAlgorithms: null);

        Assert.Equal(admitted, parameters!.ValidateKeyManagementAlgorithm!(keyManagement));
    }

    [Theory]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public async Task ValidateAsync_TheNamedClientsProfile_JudgesEachLayerBeforeDecryption(bool named, bool admitted)
    {
        ValidationParameters? parameters = null;
        _tokenValidator
            .Setup(v => v.ValidateAsync(ValidJwt, It.IsAny<ValidationParameters>()))
            .Returns((string _, ValidationParameters p) =>
            {
                parameters = p;
                return Task.FromResult<Abblix.Utils.Result<JsonWebToken, JwtValidationError>>(
                    new JwtValidationError(JwtError.InvalidToken, "not under test"));
            });
        var client = CreateClientInfo(ValidClientId);
        client.SecurityProfile = ClientSecurityProfile.Fapi1Advanced;

        await _validator.ValidateAsync(
            SingleIssuer.Tenant, named ? client : null, _clientInfoProvider.Object, ValidJwt, TokenTypePolicy.CheckedByCaller, signingAlgorithms: null);

        Assert.Equal(
            admitted,
            parameters!.ValidateKeyManagementAlgorithm!(EncryptionAlgorithms.KeyManagement.Rsa1_5));
    }

    // FAPI 1.0 Part 2 section 8.9: "jwks_uri endpoints shall be served over TLS".
    [Theory]
    [InlineData("http://client.example.com/jwks", false)]
    [InlineData("https://client.example.com/jwks", true)]
    public async Task ResolveIssuerSigningKeys_Fapi1Advanced_ReadsOnlyAnHttpsJwksUri(string jwksUri, bool read)
    {
        var clientInfo = CreateClientInfo(ValidClientId);
        clientInfo.SecurityProfile = ClientSecurityProfile.Fapi1Advanced;
        clientInfo.JwksUri = new Uri(jwksUri);
        var key = new RsaJsonWebKey { KeyId = "client-key" };
        ValidationParameters? parameters = null;

        _tokenValidator
            .Setup(v => v.ValidateAsync(ValidJwt, It.IsAny<ValidationParameters>()))
            .Returns((string _, ValidationParameters p) =>
            {
                parameters = p;
                return Task.FromResult<Abblix.Utils.Result<JsonWebToken, JwtValidationError>>(
                    new JwtValidationError(JwtError.InvalidToken, "not under test"));
            });
        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, ValidClientId))
            .ReturnsAsync(clientInfo);
        _clientKeysProvider
            .Setup(p => p.GetSigningKeys(clientInfo, false))
            .Returns(new JsonWebKey[] { key }.ToAsyncEnumerable());

        await _validator.ValidateAsync(SingleIssuer.Tenant, null, _clientInfoProvider.Object, ValidJwt, TokenTypePolicy.CheckedByCaller, signingAlgorithms: null);
        var keys = await parameters!.ResolveIssuerSigningKeys!(ValidClientId).ToArrayAsync(TestContext.Current.CancellationToken);

        Assert.Equal(read ? 1 : 0, keys.Length);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ATokenSpeakingForTheNamedClient_IsSettledOnItWithoutALookup(bool byIssuer)
    {
        var token = CreateValidToken();
        if (!byIssuer)
        {
            token.Payload.Issuer = null;
            token.Payload.ClientId = ValidClientId;
        }

        var named = CreateClientInfo(ValidClientId);
        _tokenValidator
            .Setup(v => v.ValidateAsync(ValidJwt, It.IsAny<ValidationParameters>()))
            .Returns(async (string _, ValidationParameters p) =>
            {
                if (byIssuer)
                    await p.ValidateIssuer!(ValidClientId);
                return token;
            });

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, named, _clientInfoProvider.Object, ValidJwt, TokenTypePolicy.CheckedByCaller, signingAlgorithms: null);

        Assert.True(result.TryGetSuccess(out var valid));
        Assert.Same(named, valid.Client);
        _clientInfoProvider.VerifyNoOtherCalls();
    }
}
