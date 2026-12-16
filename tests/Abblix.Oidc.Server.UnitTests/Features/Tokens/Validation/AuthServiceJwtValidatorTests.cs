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
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Storages;
using Abblix.Oidc.Server.Features.Tokens;
using Abblix.Oidc.Server.Features.Tokens.Revocation;
using Abblix.Oidc.Server.Features.Tokens.Validation;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Moq;
using Xunit;
using JsonWebKey = Abblix.Jwt.JsonWebKey;
using Abblix.Oidc.Server.Features.MultiTenancy;

namespace Abblix.Oidc.Server.UnitTests.Features.Tokens.Validation;

public class AuthServiceJwtValidatorTests
{
    private static readonly string ExpectedIssuer = TestConstants.DefaultIssuer.OriginalString;
    private const string ValidClientId = TestConstants.DefaultClientId;
    private const string InvalidClientId = "invalid_client";
    private const string ValidJwt = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature";

    private readonly Mock<IJsonWebTokenValidator> _jwtValidator;
    private readonly Mock<IClientInfoProvider> _clientInfoProvider;
    private readonly Mock<IAuthServiceKeysProvider> _serviceKeysProvider;
    private readonly IAuthServiceJwtValidator _validator;

    public AuthServiceJwtValidatorTests()
    {
        _jwtValidator = new Mock<IJsonWebTokenValidator>(MockBehavior.Strict);
        _clientInfoProvider = new Mock<IClientInfoProvider>(MockBehavior.Strict);

        // A client the token names is not registered unless a test says so, leaving the token to the presenter's
        // profile alone
        _clientInfoProvider
            .Setup(p => p.FindClientAsync(It.IsAny<TenantDefinition>(), It.IsAny<string>()))
            .ReturnsAsync(ClientAbsence.Unknown);
        _serviceKeysProvider = new Mock<IAuthServiceKeysProvider>(MockBehavior.Strict);

        _validator = new AuthServiceJwtValidator(
            new ProfiledJwtValidator(_jwtValidator.Object),
            SingleIssuer.LicensedCatalog,
            _serviceKeysProvider.Object,
            NothingRecorded.StatusCheck,
            TestOidcOptions.Defaults());
    }

    [Fact]
    public async Task ValidateAsync_WithValidIssuer_ShouldReturnSuccess()
    {
        var token = CreateValidToken();

        ValidationParameters? capturedParams = null;
        _jwtValidator
            .Setup(v => v.ValidateAsync(ValidJwt, It.IsAny<ValidationParameters>()))
            .Callback<string, ValidationParameters>((_, p) => capturedParams = p)
            .ReturnsAsync(token);

        SetupKeyProviders();

        await _validator.ValidateAsync(SingleIssuer.Tenant, null, _clientInfoProvider.Object, ValidJwt, TokenTypePolicy.CheckedByCaller);

        Assert.NotNull(capturedParams);

        var issuerValidationResult = await capturedParams.ValidateIssuer!(ExpectedIssuer);
        Assert.True(issuerValidationResult);
    }

    [Fact]
    public async Task ValidateAsync_PassesTheAcceptedTokenTypes()
    {
        var accepted = TokenTypePolicy.Exactly(JsonWebTokenTypes.AccessToken);

        ValidationParameters? capturedParams = null;
        _jwtValidator
            .Setup(v => v.ValidateAsync(ValidJwt, It.IsAny<ValidationParameters>()))
            .Callback<string, ValidationParameters>((_, p) => capturedParams = p)
            .ReturnsAsync(CreateValidToken());

        SetupKeyProviders();

        await _validator.ValidateAsync(SingleIssuer.Tenant, null, _clientInfoProvider.Object, ValidJwt, accepted);

        Assert.NotNull(capturedParams);
        Assert.Same(accepted, capturedParams.TokenTypes);
    }

    [Fact]
    public async Task ValidateAsync_WithInvalidIssuer_ShouldRejectToken()
    {
        const string invalidIssuer = "https://malicious.com";

        ValidationParameters? capturedParams = null;
        _jwtValidator
            .Setup(v => v.ValidateAsync(ValidJwt, It.IsAny<ValidationParameters>()))
            .Callback<string, ValidationParameters>((_, p) => capturedParams = p)
            .ReturnsAsync(new JwtValidationError(JwtError.InvalidToken, "Invalid issuer"));

        SetupKeyProviders();

        await _validator.ValidateAsync(SingleIssuer.Tenant, null, _clientInfoProvider.Object, ValidJwt, TokenTypePolicy.CheckedByCaller);

        Assert.NotNull(capturedParams);

        var issuerValidationResult = await capturedParams.ValidateIssuer!(invalidIssuer);
        Assert.False(issuerValidationResult);
    }

    // OpenID Connect Core 1.0 section 3.1.3.7 requires an exact match.
    [Theory]
    [InlineData("https://auth.example.com/")]
    [InlineData("https://AUTH.example.com")]
    [InlineData("HTTPS://auth.example.com")]
    [InlineData("https://auth.example.com:443")]
    public async Task ValidateAsync_TheIssuerSpelledOtherwise_IsNotThisServer(string spelledOtherwise)
    {
        ValidationParameters? capturedParams = null;
        _jwtValidator
            .Setup(v => v.ValidateAsync(ValidJwt, It.IsAny<ValidationParameters>()))
            .Callback<string, ValidationParameters>((_, p) => capturedParams = p)
            .ReturnsAsync(new JwtValidationError(JwtError.InvalidToken, "Invalid issuer"));

        SetupKeyProviders();

        await _validator.ValidateAsync(SingleIssuer.Tenant, null, _clientInfoProvider.Object, ValidJwt, TokenTypePolicy.CheckedByCaller);

        Assert.NotNull(capturedParams);
        Assert.False(await capturedParams.ValidateIssuer!(spelledOtherwise));
        Assert.False(await capturedParams.ValidateAudience!([spelledOtherwise]));
    }

    [Fact]
    public async Task ValidateAsync_WithNullIssuer_ShouldRejectToken()
    {
        ValidationParameters? capturedParams = null;
        _jwtValidator
            .Setup(v => v.ValidateAsync(ValidJwt, It.IsAny<ValidationParameters>()))
            .Callback<string, ValidationParameters>((_, p) => capturedParams = p)
            .ReturnsAsync(new JwtValidationError(JwtError.InvalidToken, "Issuer is null"));

        SetupKeyProviders();

        await _validator.ValidateAsync(SingleIssuer.Tenant, null, _clientInfoProvider.Object, ValidJwt, TokenTypePolicy.CheckedByCaller);

        Assert.NotNull(capturedParams);

        var issuerValidationResult = await capturedParams.ValidateIssuer!(null!);
        Assert.False(issuerValidationResult);
    }

    [Fact]
    public async Task ValidateAsync_WithEmptyIssuer_ShouldRejectToken()
    {
        ValidationParameters? capturedParams = null;
        _jwtValidator
            .Setup(v => v.ValidateAsync(ValidJwt, It.IsAny<ValidationParameters>()))
            .Callback<string, ValidationParameters>((_, p) => capturedParams = p)
            .ReturnsAsync(new JwtValidationError(JwtError.InvalidToken, "Issuer is empty"));

        SetupKeyProviders();

        await _validator.ValidateAsync(SingleIssuer.Tenant, null, _clientInfoProvider.Object, ValidJwt, TokenTypePolicy.CheckedByCaller);

        Assert.NotNull(capturedParams);

        var issuerValidationResult = await capturedParams.ValidateIssuer!(string.Empty);
        Assert.False(issuerValidationResult);
    }

    [Fact]
    public async Task ValidateAsync_WithIssuerAudience_ShouldReturnSuccess()
    {
        ValidationParameters? capturedParams = null;
        _jwtValidator
            .Setup(v => v.ValidateAsync(ValidJwt, It.IsAny<ValidationParameters>()))
            .Callback<string, ValidationParameters>((_, p) => capturedParams = p)
            .ReturnsAsync(CreateValidToken());

        SetupKeyProviders();

        await _validator.ValidateAsync(SingleIssuer.Tenant, null, _clientInfoProvider.Object, ValidJwt, TokenTypePolicy.CheckedByCaller);

        Assert.NotNull(capturedParams);
        Assert.True(await capturedParams.ValidateAudience!([ExpectedIssuer]));
    }

    // An audience names the party meant to consume the token; a client only asked for it.
    [Fact]
    public async Task ValidateAsync_WithRegisteredClientAudience_ShouldRejectToken()
    {
        ValidationParameters? capturedParams = null;
        _jwtValidator
            .Setup(v => v.ValidateAsync(ValidJwt, It.IsAny<ValidationParameters>()))
            .Callback<string, ValidationParameters>((_, p) => capturedParams = p)
            .ReturnsAsync(CreateValidToken());

        SetupKeyProviders();

        await _validator.ValidateAsync(SingleIssuer.Tenant, null, _clientInfoProvider.Object, ValidJwt, TokenTypePolicy.CheckedByCaller);

        // The validation itself asks the store for the client the token names; only the audience check is under test
        _clientInfoProvider.Invocations.Clear();

        Assert.NotNull(capturedParams);
        Assert.False(await capturedParams.ValidateAudience!([ValidClientId]));

        // Passing is the evidence that audience validation does not consult the client store
        _clientInfoProvider.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task ValidateAsync_WithMultipleAudiencesOneIsIssuer_ShouldReturnSuccess()
    {
        var audiences = new[] { "https://api.example.com", ExpectedIssuer, "another_invalid" };

        ValidationParameters? capturedParams = null;
        _jwtValidator
            .Setup(v => v.ValidateAsync(ValidJwt, It.IsAny<ValidationParameters>()))
            .Callback<string, ValidationParameters>((_, p) => capturedParams = p)
            .ReturnsAsync(CreateValidToken());

        SetupKeyProviders();

        await _validator.ValidateAsync(SingleIssuer.Tenant, null, _clientInfoProvider.Object, ValidJwt, TokenTypePolicy.CheckedByCaller);

        Assert.NotNull(capturedParams);
        Assert.True(await capturedParams.ValidateAudience!(audiences));
    }

    // RFC 9068 section 5, cross-JWT confusion: a token for another API must not open UserInfo.
    [Fact]
    public async Task ValidateAsync_WithMultipleAudiencesNoneIsIssuer_ShouldRejectToken()
    {
        var audiences = new[] { InvalidClientId, "https://api.example.com", "yet_another_invalid" };

        ValidationParameters? capturedParams = null;
        _jwtValidator
            .Setup(v => v.ValidateAsync(ValidJwt, It.IsAny<ValidationParameters>()))
            .Callback<string, ValidationParameters>((_, p) => capturedParams = p)
            .ReturnsAsync(new JwtValidationError(JwtError.InvalidToken, "No valid audience"));

        SetupKeyProviders();

        await _validator.ValidateAsync(SingleIssuer.Tenant, null, _clientInfoProvider.Object, ValidJwt, TokenTypePolicy.CheckedByCaller);

        Assert.NotNull(capturedParams);
        Assert.False(await capturedParams.ValidateAudience!(audiences));
    }

    [Fact]
    public async Task ValidateAsync_WithEmptyAudienceCollection_ShouldRejectToken()
    {
        ValidationParameters? capturedParams = null;
        _jwtValidator
            .Setup(v => v.ValidateAsync(ValidJwt, It.IsAny<ValidationParameters>()))
            .Callback<string, ValidationParameters>((_, p) => capturedParams = p)
            .ReturnsAsync(new JwtValidationError(JwtError.InvalidToken, "Audience is empty"));

        SetupKeyProviders();

        await _validator.ValidateAsync(SingleIssuer.Tenant, null, _clientInfoProvider.Object, ValidJwt, TokenTypePolicy.CheckedByCaller);

        Assert.NotNull(capturedParams);

        var audienceValidationResult = await capturedParams.ValidateAudience!([]);
        Assert.False(audienceValidationResult);
    }

    [Fact]
    public async Task ValidateAsync_WithoutOptions_ShouldUseDefaultOptions()
    {
        ValidationParameters? capturedParams = null;
        _jwtValidator
            .Setup(v => v.ValidateAsync(ValidJwt, It.IsAny<ValidationParameters>()))
            .Callback<string, ValidationParameters>((_, p) => capturedParams = p)
            .ReturnsAsync(CreateValidToken());

        SetupKeyProviders();

        await _validator.ValidateAsync(SingleIssuer.Tenant, null, _clientInfoProvider.Object, ValidJwt, TokenTypePolicy.CheckedByCaller);

        Assert.NotNull(capturedParams);
        Assert.Equal(ValidationOptions.Default, capturedParams.Options);
    }

    [Fact]
    public async Task ValidateAsync_WithCustomOptions_ShouldApplyOptions()
    {
        const ValidationOptions customOptions = ValidationOptions.ValidateIssuer | ValidationOptions.ValidateLifetime;

        ValidationParameters? capturedParams = null;
        _jwtValidator
            .Setup(v => v.ValidateAsync(ValidJwt, It.IsAny<ValidationParameters>()))
            .Callback<string, ValidationParameters>((_, p) => capturedParams = p)
            .ReturnsAsync(CreateValidToken());

        SetupKeyProviders();

        await _validator.ValidateAsync(SingleIssuer.Tenant, null, _clientInfoProvider.Object, ValidJwt, TokenTypePolicy.CheckedByCaller, customOptions);

        Assert.NotNull(capturedParams);
        Assert.Equal(customOptions, capturedParams.Options);
    }

    [Fact]
    public async Task ValidateAsync_WithNoValidationOptions_ShouldPassNoOptionsToValidator()
    {
        const ValidationOptions noOptions = 0;

        ValidationParameters? capturedParams = null;
        _jwtValidator
            .Setup(v => v.ValidateAsync(ValidJwt, It.IsAny<ValidationParameters>()))
            .Callback<string, ValidationParameters>((_, p) => capturedParams = p)
            .ReturnsAsync(CreateValidToken());

        SetupKeyProviders();

        await _validator.ValidateAsync(SingleIssuer.Tenant, null, _clientInfoProvider.Object, ValidJwt, TokenTypePolicy.CheckedByCaller, noOptions);

        Assert.NotNull(capturedParams);
        Assert.Equal(noOptions, capturedParams.Options);
    }

    [Fact]
    public async Task ValidateAsync_ShouldResolveSigningKeysFromProvider()
    {
        var signingKey1 = new RsaJsonWebKey { KeyId = "key1", Algorithm = SigningAlgorithms.RS256 };
        var signingKey2 = new RsaJsonWebKey { KeyId = "key2", Algorithm = SigningAlgorithms.RS256 };
        var signingKeys = new[] { signingKey1, signingKey2 };

        ValidationParameters? capturedParams = null;
        _jwtValidator
            .Setup(v => v.ValidateAsync(ValidJwt, It.IsAny<ValidationParameters>()))
            .Callback<string, ValidationParameters>((_, p) => capturedParams = p)
            .ReturnsAsync(CreateValidToken());

        _serviceKeysProvider
            .Setup(p => p.GetSigningKeys(TestTenant.Matched, It.IsAny<bool>()))
            .Returns(signingKeys.ToAsyncEnumerable());

        _serviceKeysProvider
            .Setup(p => p.GetEncryptionKeys(TestTenant.Matched, true))
            .Returns(AsyncEnumerable.Empty<JsonWebKey>());

        await _validator.ValidateAsync(SingleIssuer.Tenant, null, _clientInfoProvider.Object, ValidJwt, TokenTypePolicy.CheckedByCaller);

        Assert.NotNull(capturedParams);
        var resolvedKeys = await capturedParams.ResolveIssuerSigningKeys!(null!).ToArrayAsync(TestContext.Current.CancellationToken);
        Assert.Equal(signingKeys.Length, resolvedKeys.Length);
    }

    [Fact]
    public async Task ValidateAsync_ShouldResolveEncryptionKeysWithPrivateKeys()
    {
        var encryptionKey1 = new RsaJsonWebKey { KeyId = "enc1", Algorithm = "RSA-OAEP" };
        var encryptionKey2 = new RsaJsonWebKey { KeyId = "enc2", Algorithm = "RSA-OAEP" };
        var encryptionKeys = new[] { encryptionKey1, encryptionKey2 };

        ValidationParameters? capturedParams = null;
        _jwtValidator
            .Setup(v => v.ValidateAsync(ValidJwt, It.IsAny<ValidationParameters>()))
            .Callback<string, ValidationParameters>((_, p) => capturedParams = p)
            .ReturnsAsync(CreateValidToken());

        _serviceKeysProvider
            .Setup(p => p.GetSigningKeys(TestTenant.Matched, It.IsAny<bool>()))
            .Returns(AsyncEnumerable.Empty<JsonWebKey>());

        _serviceKeysProvider
            .Setup(p => p.GetEncryptionKeys(TestTenant.Matched, true))
            .Returns(encryptionKeys.ToAsyncEnumerable());

        await _validator.ValidateAsync(SingleIssuer.Tenant, null, _clientInfoProvider.Object, ValidJwt, TokenTypePolicy.CheckedByCaller);

        Assert.NotNull(capturedParams);
        var resolvedKeys = await capturedParams.ResolveTokenDecryptionKeys!(null!).ToArrayAsync(TestContext.Current.CancellationToken);
        Assert.Equal(encryptionKeys.Length, resolvedKeys.Length);

        _serviceKeysProvider.Verify(p => p.GetEncryptionKeys(TestTenant.Matched, true), Times.Once);
    }

    [Fact]
    public async Task ValidateAsync_WithNoSigningKeys_ShouldReturnEmptyKeyCollection()
    {
        ValidationParameters? capturedParams = null;
        _jwtValidator
            .Setup(v => v.ValidateAsync(ValidJwt, It.IsAny<ValidationParameters>()))
            .Callback<string, ValidationParameters>((_, p) => capturedParams = p)
            .ReturnsAsync(new JwtValidationError(JwtError.InvalidToken, "No signing keys available"));

        _serviceKeysProvider
            .Setup(p => p.GetSigningKeys(TestTenant.Matched, It.IsAny<bool>()))
            .Returns(AsyncEnumerable.Empty<JsonWebKey>());

        _serviceKeysProvider
            .Setup(p => p.GetEncryptionKeys(TestTenant.Matched, true))
            .Returns(AsyncEnumerable.Empty<JsonWebKey>());

        await _validator.ValidateAsync(SingleIssuer.Tenant, null, _clientInfoProvider.Object, ValidJwt, TokenTypePolicy.CheckedByCaller);

        Assert.NotNull(capturedParams);
        var resolvedKeys = await capturedParams.ResolveIssuerSigningKeys!(null!).ToArrayAsync(TestContext.Current.CancellationToken);
        Assert.Empty(resolvedKeys);
    }

    [Fact]
    public async Task ValidateAsync_WithValidSignedJwt_ShouldReturnValidToken()
    {
        var token = CreateValidToken();
        var clientInfo = CreateClientInfo(ValidClientId);

        _jwtValidator
            .Setup(v => v.ValidateAsync(ValidJwt, It.IsAny<ValidationParameters>()))
            .ReturnsAsync(token);

        SetupKeyProviders();

        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, ValidClientId))
            .ReturnsAsync(clientInfo);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, null, _clientInfoProvider.Object, ValidJwt, TokenTypePolicy.CheckedByCaller);

        Assert.True(result.TryGetSuccess(out var validToken));
        Assert.Same(token, validToken);

        _jwtValidator.Verify(v => v.ValidateAsync(ValidJwt, It.IsAny<ValidationParameters>()), Times.Once);
    }

    [Fact]
    public async Task ValidateAsync_WithInvalidSignature_ShouldReturnError()
    {
        _jwtValidator
            .Setup(v => v.ValidateAsync(ValidJwt, It.IsAny<ValidationParameters>()))
            .ReturnsAsync(new JwtValidationError(JwtError.InvalidToken, "Invalid signature"));

        SetupKeyProviders();

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, null, _clientInfoProvider.Object, ValidJwt, TokenTypePolicy.CheckedByCaller);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(JwtError.InvalidToken, error.Error);
        Assert.Contains("Invalid signature", error.ErrorDescription);
    }

    [Fact]
    public async Task ValidateAsync_WithExpiredToken_ShouldReturnError()
    {
        _jwtValidator
            .Setup(v => v.ValidateAsync(ValidJwt, It.IsAny<ValidationParameters>()))
            .ReturnsAsync(new JwtValidationError(JwtError.InvalidToken, "Token expired"));

        SetupKeyProviders();

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, null, _clientInfoProvider.Object, ValidJwt, TokenTypePolicy.CheckedByCaller);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(JwtError.InvalidToken, error.Error);
        Assert.Contains("Token expired", error.ErrorDescription);
    }

    [Fact]
    public async Task ValidateAsync_ShouldConfigureAllValidationParameters()
    {
        ValidationParameters? capturedParams = null;
        _jwtValidator
            .Setup(v => v.ValidateAsync(ValidJwt, It.IsAny<ValidationParameters>()))
            .Callback<string, ValidationParameters>((_, p) => capturedParams = p)
            .ReturnsAsync(CreateValidToken());

        SetupKeyProviders();

        await _validator.ValidateAsync(SingleIssuer.Tenant, null, _clientInfoProvider.Object, ValidJwt, TokenTypePolicy.CheckedByCaller);

        Assert.NotNull(capturedParams);
        Assert.NotNull(capturedParams.ValidateIssuer);
        Assert.NotNull(capturedParams.ValidateAudience);
        Assert.NotNull(capturedParams.ResolveIssuerSigningKeys);
        Assert.NotNull(capturedParams.ResolveTokenDecryptionKeys);
        Assert.Equal(ValidationOptions.Default, capturedParams.Options);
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
                Issuer = ExpectedIssuer,
                Audiences = [ValidClientId],
                Subject = "user_123",
                IssuedAt = TimeProvider.System.GetUtcNow(),
                ExpiresAt = TimeProvider.System.GetUtcNow().AddHours(1),
                NotBefore = TimeProvider.System.GetUtcNow(),
            }
        };
    }

    // What is recorded about a refresh token is kept for the tenant and creation it was issued at.
    [Theory]
    [InlineData(null, false)]
    [InlineData(TestIssuer.TenantId + "~1", false)]
    [InlineData("other", false)]
    [InlineData(TestIssuer.TenantId, true)]
    public async Task ValidateAsync_ARefreshToken_IsAcceptedOnlyAtTheTenantItNames(string? tenant, bool accepted)
    {
        var token = CreateValidToken();
        token.Header.Type = JwtTypes.RefreshToken;
        if (tenant is not null)
            token.Payload.Json.SetProperty(RefreshTokenTenant.ClaimType, tenant);

        _jwtValidator.Setup(v => v.ValidateAsync(ValidJwt, It.IsAny<ValidationParameters>())).ReturnsAsync(token);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, null, _clientInfoProvider.Object, ValidJwt, TokenTypePolicy.Exactly(JwtTypes.RefreshToken));

        Assert.Equal(accepted, result.TryGetSuccess(out _));
    }

    [Theory]
    [InlineData(null, JwtTypes.RefreshToken, false)]
    [InlineData("acme", JwtTypes.RefreshToken, false)]
    [InlineData("acme~g1", JwtTypes.RefreshToken, false)]
    [InlineData("acme~g1", "application/" + JwtTypes.RefreshToken, false)]
    [InlineData("acme~g2", JwtTypes.RefreshToken, true)]
    public async Task ValidateAsync_ARefreshToken_AtATenantCreatedAgain_IsAcceptedOnlyNamingThisCreation(
        string? tenant,
        string type,
        bool accepted)
    {
        var served = new TenantDefinition { Id = "acme", Issuer = TestConstants.DefaultIssuer, Generation = "g2" };
        IAuthServiceJwtValidator validator = new AuthServiceJwtValidator(
            new ProfiledJwtValidator(_jwtValidator.Object),
            SingleIssuer.HostCatalog,
            _serviceKeysProvider.Object,
            NothingRecorded.StatusCheck,
            TestOidcOptions.Defaults());

        var token = CreateValidToken();
        token.Header.Type = type;
        if (tenant is not null)
            token.Payload.Json.SetProperty(RefreshTokenTenant.ClaimType, tenant);

        _jwtValidator.Setup(v => v.ValidateAsync(ValidJwt, It.IsAny<ValidationParameters>())).ReturnsAsync(token);

        var result = await validator.ValidateAsync(served, null, _clientInfoProvider.Object, ValidJwt, TokenTypePolicy.Exactly(JwtTypes.RefreshToken));

        Assert.Equal(accepted, result.TryGetSuccess(out _));
    }

    [Fact]
    public async Task ValidateAsync_ARefreshTokenOfAnotherCreation_IsRefusedBeforeItsRecordsAreRead()
    {
        // Strict: any read of the records fails the test
        var registry = new Mock<ITokenRegistry>(MockBehavior.Strict);
        IAuthServiceJwtValidator validator = new AuthServiceJwtValidator(
            new ProfiledJwtValidator(_jwtValidator.Object),
            SingleIssuer.LicensedCatalog,
            _serviceKeysProvider.Object,
            new TokenStatusCheck(
                registry.Object,
                new Mock<IRevocationCutoffChecker>(MockBehavior.Strict).Object,
                new GrantRevocation(registry.Object),
                new RegistrationAccessTokenBinding(Mock.Of<IClientInfoManager>())),
            TestOidcOptions.Defaults());

        var token = CreateValidToken();
        token.Header.Type = JwtTypes.RefreshToken;
        token.Payload.JwtId = "jti-1";
        token.Payload.GrantId = "grant-1";
        token.Payload.Json.SetProperty(RefreshTokenTenant.ClaimType, "another~g1");
        _jwtValidator.Setup(v => v.ValidateAsync(ValidJwt, It.IsAny<ValidationParameters>())).ReturnsAsync(token);

        var result = await validator.ValidateAsync(SingleIssuer.Tenant, null, _clientInfoProvider.Object, ValidJwt, TokenTypePolicy.Exactly(JwtTypes.RefreshToken));

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(JwtError.InvalidToken, error.Error);
    }

    [Fact]
    public async Task ValidateAsync_ATokenOtherThanARefreshToken_NeedsNoTenant()
    {
        var token = CreateValidToken();
        token.Header.Type = JwtTypes.RegistrationAccessToken;
        token.Payload.JwtId = NothingRecorded.RegistrationAccessTokenId;
        _jwtValidator.Setup(v => v.ValidateAsync(ValidJwt, It.IsAny<ValidationParameters>())).ReturnsAsync(token);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, null, _clientInfoProvider.Object, ValidJwt, TokenTypePolicy.Exactly(JwtTypes.RegistrationAccessToken));

        Assert.True(result.TryGetSuccess(out _));
    }

    private static ClientInfo CreateClientInfo(string clientId)
    {
        return new ClientInfo(clientId)
        {
            ClientSecrets = [],
        };
    }

    private void SetupKeyProviders()
    {
        _serviceKeysProvider
            .Setup(p => p.GetSigningKeys(TestTenant.Matched, It.IsAny<bool>()))
            .Returns(AsyncEnumerable.Empty<JsonWebKey>());

        _serviceKeysProvider
            .Setup(p => p.GetEncryptionKeys(TestTenant.Matched, true))
            .Returns(AsyncEnumerable.Empty<JsonWebKey>());
    }

    // FAPI 1.0 Part 2 section 8.6.1 forbids RSA1_5 for any JWE, decrypted ones included.
    [Theory]
    [InlineData(ClientSecurityProfile.Fapi1Advanced, EncryptionAlgorithms.KeyManagement.Rsa1_5, false)]
    [InlineData(ClientSecurityProfile.Fapi1Advanced, EncryptionAlgorithms.KeyManagement.RsaOaep256, true)]
    [InlineData(ClientSecurityProfile.None, EncryptionAlgorithms.KeyManagement.Rsa1_5, true)]
    public async Task ValidateAsync_TheTenantsProfile_JudgesEachLayerBeforeDecryption(
        ClientSecurityProfile profile, string keyManagement, bool admitted)
    {
        ValidationParameters? parameters = null;
        _jwtValidator
            .Setup(v => v.ValidateAsync(ValidJwt, It.IsAny<ValidationParameters>()))
            .Returns((string _, ValidationParameters p) =>
            {
                parameters = p;
                return Task.FromResult<Abblix.Utils.Result<JsonWebToken, JwtValidationError>>(
                    new JwtValidationError(JwtError.InvalidToken, "not under test"));
            });
        var tenant = new TestIssuer { DefaultSecurityProfile = profile }.ToTenant();

        await _validator.ValidateAsync(tenant, null, _clientInfoProvider.Object, ValidJwt, TokenTypePolicy.CheckedByCaller);

        Assert.Equal(admitted, parameters!.ValidateKeyManagementAlgorithm?.Invoke(keyManagement) ?? true);
    }

    // FAPI 2.0 section 5.4.1 (PS256, ES256, EdDSA) and FAPI 1.0 Part 2 section 8.6 (PS256, ES256)
    // bound processing too.
    [Theory]
    [InlineData(ClientSecurityProfile.Fapi1Advanced, true)]
    [InlineData(ClientSecurityProfile.Fapi2, true)]
    [InlineData(ClientSecurityProfile.None, false)]
    public async Task ValidateAsync_TheTenantsProfile_BoundsTheSignatureAlgorithms(ClientSecurityProfile profile, bool bounded)
    {
        ValidationParameters? parameters = null;
        _jwtValidator
            .Setup(v => v.ValidateAsync(ValidJwt, It.IsAny<ValidationParameters>()))
            .Returns((string _, ValidationParameters p) =>
            {
                parameters = p;
                return Task.FromResult<Abblix.Utils.Result<JsonWebToken, JwtValidationError>>(
                    new JwtValidationError(JwtError.InvalidToken, "not under test"));
            });
        var tenant = new TestIssuer { DefaultSecurityProfile = profile }.ToTenant();

        await _validator.ValidateAsync(tenant, null, _clientInfoProvider.Object, ValidJwt, TokenTypePolicy.CheckedByCaller);

        if (bounded)
            Assert.Equal([SigningAlgorithms.ES256, SigningAlgorithms.PS256], parameters!.AllowedSigningAlgorithms!.Order());
        else
            Assert.Null(parameters!.AllowedSigningAlgorithms);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ValidateAsync_ThePresentingClientsProfile_BoundsTheAlgorithms(bool clientKnown)
    {
        ValidationParameters? parameters = null;
        _jwtValidator
            .Setup(v => v.ValidateAsync(ValidJwt, It.IsAny<ValidationParameters>()))
            .Returns((string _, ValidationParameters p) =>
            {
                parameters = p;
                return Task.FromResult<Abblix.Utils.Result<JsonWebToken, JwtValidationError>>(
                    new JwtValidationError(JwtError.InvalidToken, "not under test"));
            });
        var client = new ClientInfo(ValidClientId) { SecurityProfile = ClientSecurityProfile.Fapi1Advanced };

        await _validator.ValidateAsync(
            SingleIssuer.Tenant, clientKnown ? client : null, _clientInfoProvider.Object, ValidJwt, TokenTypePolicy.CheckedByCaller);

        if (clientKnown)
        {
            Assert.Equal([SigningAlgorithms.ES256, SigningAlgorithms.PS256], parameters!.AllowedSigningAlgorithms!.Order());
            Assert.False(parameters.ValidateKeyManagementAlgorithm!(EncryptionAlgorithms.KeyManagement.Rsa1_5));
        }
        else
        {
            Assert.Null(parameters!.AllowedSigningAlgorithms);
        }
    }

    // Both clients' profiles apply to processing, the stricter winning.
    [Theory]
    [InlineData(null, ClientSecurityProfile.Fapi1Advanced, SigningAlgorithms.RS256, false)]
    [InlineData(ClientSecurityProfile.Fapi1Advanced, null, SigningAlgorithms.RS256, false)]
    [InlineData(null, null, SigningAlgorithms.RS256, true)]
    [InlineData(null, ClientSecurityProfile.Fapi1Advanced, SigningAlgorithms.PS256, true)]
    public async Task ValidateAsync_ATokenOfAnotherClient_IsHeldToTheStricterProfile(
        ClientSecurityProfile? presenterProfile, ClientSecurityProfile? ownerProfile, string algorithm, bool accepted)
    {
        const string ownerId = "owner";
        var token = CreateValidToken();
        token.Header.Algorithm = algorithm;
        token.Payload.ClientId = ownerId;
        SetupHonouringValidator(token, keyManagement: null);
        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, ownerId))
            .ReturnsAsync(new ClientInfo(ownerId) { SecurityProfile = ownerProfile });
        var presenter = new ClientInfo(ValidClientId) { SecurityProfile = presenterProfile };

        var result = await _validator.ValidateAsync(
            SingleIssuer.Tenant, presenter, _clientInfoProvider.Object, ValidJwt, TokenTypePolicy.CheckedByCaller);

        Assert.Equal(accepted, result.TryGetSuccess(out _));
    }

    [Theory]
    [InlineData(ClientSecurityProfile.Fapi2, SigningAlgorithms.RS256, false)]
    [InlineData(null, SigningAlgorithms.RS256, true)]
    [InlineData(ClientSecurityProfile.Fapi2, SigningAlgorithms.PS256, true)]
    public async Task ValidateAsync_ATokenWithNoPresenter_IsHeldToItsOwnersProfile(
        ClientSecurityProfile? ownerProfile, string algorithm, bool accepted)
    {
        const string ownerId = "owner";
        var token = CreateValidToken();
        token.Header.Algorithm = algorithm;
        token.Payload.ClientId = ownerId;
        SetupHonouringValidator(token, keyManagement: null);
        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, ownerId))
            .ReturnsAsync(new ClientInfo(ownerId) { SecurityProfile = ownerProfile });

        var result = await _validator.ValidateAsync(
            SingleIssuer.Tenant, client: null, _clientInfoProvider.Object, ValidJwt, TokenTypePolicy.CheckedByCaller);

        Assert.Equal(accepted, result.TryGetSuccess(out _));
    }

    [Theory]
    [InlineData(ClientSecurityProfile.Fapi1Advanced, false)]
    [InlineData(null, true)]
    public async Task ValidateAsync_AnIdToken_IsHeldToTheProfileOfTheClientItsAudienceNames(
        ClientSecurityProfile? ownerProfile, bool accepted)
    {
        const string ownerId = "owner";
        var token = CreateValidToken();
        token.Header.Algorithm = SigningAlgorithms.RS256;
        token.Payload.Audiences = [ownerId];
        SetupHonouringValidator(token, keyManagement: null);
        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, ownerId))
            .ReturnsAsync(new ClientInfo(ownerId) { SecurityProfile = ownerProfile });

        var result = await _validator.ValidateAsync(
            SingleIssuer.Tenant, null, _clientInfoProvider.Object, ValidJwt, TokenTypePolicy.CheckedByCaller);

        Assert.Equal(accepted, result.TryGetSuccess(out _));
    }

    // This server alone creates and reads a registration access token, under the tenant's profile.
    [Theory]
    [InlineData(ClientSecurityProfile.Fapi2)]
    [InlineData(null)]
    public async Task ValidateAsync_ARegistrationAccessToken_IsReadUnderTheTenantsProfile(
        ClientSecurityProfile? ownerProfile)
    {
        const string ownerId = "owner";
        var token = CreateValidToken();
        token.Header.Type = JwtTypes.RegistrationAccessToken;
        token.Payload.JwtId = NothingRecorded.RegistrationAccessTokenId;
        token.Header.Algorithm = SigningAlgorithms.RS256;
        token.Payload.Subject = ownerId;
        token.Payload.Audiences = [ExpectedIssuer];
        SetupHonouringValidator(token, keyManagement: null);
        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, ownerId))
            .ReturnsAsync(new ClientInfo(ownerId) { SecurityProfile = ownerProfile });

        var result = await _validator.ValidateAsync(
            SingleIssuer.Tenant, null, _clientInfoProvider.Object, ValidJwt, TokenTypePolicy.CheckedByCaller);

        Assert.True(result.TryGetSuccess(out _));
    }

    [Theory]
    [InlineData(ClientSecurityProfile.Fapi1Advanced, false)]
    [InlineData(null, true)]
    public async Task ValidateAsync_ATokenOfAnotherClient_HasEachLayerJudgedForItsOwner(
        ClientSecurityProfile? ownerProfile, bool accepted)
    {
        const string ownerId = "owner";
        var token = CreateValidToken();
        token.Header.Algorithm = SigningAlgorithms.PS256;
        token.Payload.ClientId = ownerId;
        SetupHonouringValidator(token, EncryptionAlgorithms.KeyManagement.Rsa1_5);
        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, ownerId))
            .ReturnsAsync(new ClientInfo(ownerId) { SecurityProfile = ownerProfile });

        var result = await _validator.ValidateAsync(
            SingleIssuer.Tenant, new ClientInfo(ValidClientId), _clientInfoProvider.Object, ValidJwt, TokenTypePolicy.CheckedByCaller);

        Assert.Equal(accepted, result.TryGetSuccess(out _));
    }

    private void SetupHonouringValidator(JsonWebToken token, string? keyManagement)
    {
        SetupKeyProviders();
        _jwtValidator
            .Setup(v => v.ValidateAsync(ValidJwt, It.IsAny<ValidationParameters>()))
            .Returns((string _, ValidationParameters p) => Task.FromResult(Judged(token, keyManagement, p)));
    }

    private static Abblix.Utils.Result<JsonWebToken, JwtValidationError> Judged(
        JsonWebToken token, string? keyManagement, ValidationParameters parameters)
    {
        if (parameters.AllowedSigningAlgorithms is { } allowed && !allowed.Contains(token.Header.Algorithm!))
            return new JwtValidationError(JwtError.InvalidAlgorithm, "outside the list");

        if (keyManagement is not null && parameters.ValidateKeyManagementAlgorithm?.Invoke(keyManagement) == false)
            return new JwtValidationError(JwtError.InvalidAlgorithm, "layer refused");

        return token;
    }
}
