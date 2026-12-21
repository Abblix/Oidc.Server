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
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Features.Tokens;
using Abblix.Oidc.Server.Features.Tokens.Formatters;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Microsoft.Extensions.Options;
using Moq;
using Xunit;
using JsonWebKey = Abblix.Jwt.JsonWebKey;
using Abblix.Oidc.Server.Features.MultiTenancy;

namespace Abblix.Oidc.Server.UnitTests.Features.Tokens.Formatters;

public class AuthServiceJwtFormatterTests
{
    private const string EncodedJwt = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature";
    private const string ContentEnc = EncryptionAlgorithms.ContentEncryption.Aes256CbcHmacSha512;

    private readonly Mock<IJsonWebTokenCreator> _jwtCreator;
    private readonly Mock<IAuthServiceKeysProvider> _keysProvider;
    private readonly AuthServiceJwtFormatter _formatter;

    private readonly JsonWebKey _signingKeyRS256;
    private readonly JsonWebKey _signingKeyRS256Alt;
    private readonly JsonWebKey _signingKeyRS384;
    private readonly JsonWebKey _encryptionKey;

    public AuthServiceJwtFormatterTests()
    {
        _jwtCreator = new Mock<IJsonWebTokenCreator>(MockBehavior.Strict);
        _keysProvider = new Mock<IAuthServiceKeysProvider>(MockBehavior.Strict);

        _formatter = new AuthServiceJwtFormatter(new ProfiledJwtIssuer(_jwtCreator.Object, TestEncryptionAlgorithms.Every), _keysProvider.Object, TestEncryptionAlgorithms.Every, Abblix.Oidc.Server.UnitTests.TestInfrastructure.TestSigningAlgorithms.Registered);

        _signingKeyRS256 = new RsaJsonWebKey { Modulus = TestKeyMaterial.Rsa2048Modulus, KeyId = "sig-rs256", Algorithm = SigningAlgorithms.RS256 };
        _signingKeyRS256Alt = new RsaJsonWebKey { Modulus = TestKeyMaterial.Rsa2048Modulus, KeyId = "sig-rs256-alt", Algorithm = SigningAlgorithms.RS256 };
        _signingKeyRS384 = new RsaJsonWebKey { Modulus = TestKeyMaterial.Rsa2048Modulus, KeyId = "sig-rs384", Algorithm = SigningAlgorithms.RS384 };
        _encryptionKey = new RsaJsonWebKey
        {
            KeyId = "enc-key",
            Algorithm = EncryptionAlgorithms.KeyManagement.RsaOaep,
        };
    }

    private static ServiceJwtEncryption SignedOnly => new(
        Encrypt: false, KeyManagementAlgorithm: null, KeyId: null, ContentEnc);

    private static ServiceJwtEncryption Encrypt(string? keyManagementAlgorithm = null, string? keyId = null) => new(
        Encrypt: true, keyManagementAlgorithm, keyId, ContentEnc);

    private static ServiceJwtEncryption Unstated => new(
        Encrypt: null, KeyManagementAlgorithm: null, KeyId: null, ContentEnc);

    private void SetupSigningKeys(params JsonWebKey[] keys) =>
        _keysProvider.Setup(p => p.GetSigningKeys(TestTenant.Matched, true)).Returns(keys.ToAsyncEnumerable());

    private void SetupEncryptionKeys(params JsonWebKey[] keys) =>
        _keysProvider.Setup(p => p.GetEncryptionKeys(TestTenant.Matched, false)).Returns(keys.ToAsyncEnumerable());

    private static JsonWebToken TokenWith(string algorithm = SigningAlgorithms.RS256, string? keyId = null) => new()
    {
        Header = { Algorithm = algorithm, KeyId = keyId },
        Payload = { Subject = "user123" },
    };

    [Theory]
    [InlineData(JwtTypes.RefreshToken, TestIssuer.TenantId + "~g2")]
    [InlineData("application/" + JwtTypes.RefreshToken, TestIssuer.TenantId + "~g2")]
    [InlineData(JwtTypes.RegistrationAccessToken, null)]
    public async Task FormatAsync_NamesTheTenantAndCreation_InARefreshTokenOnly(string type, string? named)
    {
        var created = new TenantDefinition { Id = TestIssuer.TenantId, Issuer = TestConstants.DefaultIssuer, Generation = "g2" };
        var formatter = new AuthServiceJwtFormatter(new ProfiledJwtIssuer(_jwtCreator.Object, TestEncryptionAlgorithms.Every), _keysProvider.Object, TestEncryptionAlgorithms.Every, Abblix.Oidc.Server.UnitTests.TestInfrastructure.TestSigningAlgorithms.Registered);

        var token = TokenWith();
        token.Header.Type = type;
        SetupSigningKeys(_signingKeyRS256);
        _jwtCreator
            .Setup(c => c.IssueAsync(token, It.IsAny<JsonWebKey>(), null, It.IsAny<string>(), It.IsAny<string>()))
            .ReturnsAsync(EncodedJwt);

        await formatter.FormatAsync(created, token, client: null, SignedOnly);

        Assert.Equal(named, token.Payload.Json.GetProperty<string>(RefreshTokenTenant.ClaimType));
    }

    [Fact]
    public async Task FormatAsync_SelectsSigningKeyByHeaderAlgorithm()
    {
        var token = TokenWith(SigningAlgorithms.RS384);
        SetupSigningKeys(_signingKeyRS256, _signingKeyRS384);

        JsonWebKey? capturedSigningKey = null;
        _jwtCreator
            .Setup(c => c.IssueAsync(token, It.IsAny<JsonWebKey>(), null, It.IsAny<string>(), It.IsAny<string>()))
            .Callback<JsonWebToken, JsonWebKey, JsonWebKey?, string, string>((_, sig, _, _, _) => capturedSigningKey = sig)
            .ReturnsAsync(EncodedJwt);

        await _formatter.FormatAsync(SingleIssuer.Tenant, token, client: null, SignedOnly);

        Assert.Same(_signingKeyRS384, capturedSigningKey);
    }

    [Fact]
    public async Task FormatAsync_WithPinnedSigningKeyId_SelectsThatKey()
    {
        var token = TokenWith(SigningAlgorithms.RS256, keyId: "sig-rs256-alt");
        SetupSigningKeys(_signingKeyRS256, _signingKeyRS256Alt);

        JsonWebKey? capturedSigningKey = null;
        _jwtCreator
            .Setup(c => c.IssueAsync(token, It.IsAny<JsonWebKey>(), null, It.IsAny<string>(), It.IsAny<string>()))
            .Callback<JsonWebToken, JsonWebKey, JsonWebKey?, string, string>((_, sig, _, _, _) => capturedSigningKey = sig)
            .ReturnsAsync(EncodedJwt);

        await _formatter.FormatAsync(SingleIssuer.Tenant, token, client: null, SignedOnly);

        Assert.Same(_signingKeyRS256Alt, capturedSigningKey);
    }

    // The strict mock has no GetEncryptionKeys setup, so resolving encryption keys fails the test.
    [Fact]
    public async Task FormatAsync_SignedOnly_IssuesJwsWithoutResolvingEncryptionKeys()
    {
        var token = TokenWith();
        SetupSigningKeys(_signingKeyRS256);

        JsonWebKey? capturedEncryptionKey = null;
        _jwtCreator
            .Setup(c => c.IssueAsync(token, _signingKeyRS256, null, It.IsAny<string>(), It.IsAny<string>()))
            .Callback<JsonWebToken, JsonWebKey, JsonWebKey?, string, string>((_, _, enc, _, _) => capturedEncryptionKey = enc)
            .ReturnsAsync(EncodedJwt);

        var result = await _formatter.FormatAsync(SingleIssuer.Tenant, token, client: null, SignedOnly);

        Assert.Equal(EncodedJwt, result);
        Assert.Null(capturedEncryptionKey);
        _keysProvider.Verify(p => p.GetEncryptionKeys(It.IsAny<TenantDefinition>(), It.IsAny<bool>()), Times.Never);
    }

    [Fact]
    public async Task FormatAsync_EncryptDisabledWithSettingsRetained_SignsOnly()
    {
        var token = TokenWith();
        SetupSigningKeys(_signingKeyRS256);

        var disabledButConfigured = new ServiceJwtEncryption(
            Encrypt: false,
            EncryptionAlgorithms.KeyManagement.RsaOaep256,
            KeyId: "enc-key",
            ContentEnc);

        JsonWebKey? capturedEncryptionKey = null;
        _jwtCreator
            .Setup(c => c.IssueAsync(token, _signingKeyRS256, null, It.IsAny<string>(), It.IsAny<string>()))
            .Callback<JsonWebToken, JsonWebKey, JsonWebKey?, string, string>((_, _, enc, _, _) => capturedEncryptionKey = enc)
            .ReturnsAsync(EncodedJwt);

        await _formatter.FormatAsync(SingleIssuer.Tenant, token, client: null, disabledButConfigured);

        Assert.Null(capturedEncryptionKey);
        _keysProvider.Verify(p => p.GetEncryptionKeys(It.IsAny<TenantDefinition>(), It.IsAny<bool>()), Times.Never);
    }

    [Fact]
    public async Task FormatAsync_Encrypt_DerivesKeyManagementAlgorithmFromKey()
    {
        var token = TokenWith();
        SetupSigningKeys(_signingKeyRS256);
        // Declares RSA-OAEP
        SetupEncryptionKeys(_encryptionKey);

        string? capturedAlg = null;
        JsonWebKey? capturedEncryptionKey = null;
        _jwtCreator
            .Setup(c => c.IssueAsync(token, _signingKeyRS256, It.IsAny<JsonWebKey?>(), It.IsAny<string>(), ContentEnc))
            .Callback<JsonWebToken, JsonWebKey, JsonWebKey?, string, string>((_, _, enc, alg, _) =>
            {
                capturedEncryptionKey = enc;
                capturedAlg = alg;
            })
            .ReturnsAsync(EncodedJwt);

        await _formatter.FormatAsync(SingleIssuer.Tenant, token, client: null, Encrypt());

        Assert.Same(_encryptionKey, capturedEncryptionKey);
        Assert.Equal(EncryptionAlgorithms.KeyManagement.RsaOaep, capturedAlg);
    }

    [Fact]
    public async Task FormatAsync_Encrypt_FallsBackToRsaOaep256_WhenKeyDeclaresNoAlgorithm()
    {
        var token = TokenWith();
        var agnosticKey = new RsaJsonWebKey { Modulus = TestKeyMaterial.Rsa2048Modulus, KeyId = "enc-agnostic", Algorithm = null };
        SetupSigningKeys(_signingKeyRS256);
        SetupEncryptionKeys(agnosticKey);

        string? capturedAlg = null;
        _jwtCreator
            .Setup(c => c.IssueAsync(token, _signingKeyRS256, agnosticKey, It.IsAny<string>(), ContentEnc))
            .Callback<JsonWebToken, JsonWebKey, JsonWebKey?, string, string>((_, _, _, alg, _) => capturedAlg = alg)
            .ReturnsAsync(EncodedJwt);

        await _formatter.FormatAsync(SingleIssuer.Tenant, token, client: null, Encrypt());

        Assert.Equal(EncryptionAlgorithms.KeyManagement.RsaOaep256, capturedAlg);
    }

    [Fact]
    public async Task FormatAsync_Encrypt_ExplicitPolicyAlgorithmSelectsAgnosticKeyAndSetsHeaderAlgorithm()
    {
        var token = TokenWith();
        var agnosticKey = new RsaJsonWebKey { Modulus = TestKeyMaterial.Rsa2048Modulus, KeyId = "enc-agnostic", Algorithm = null };
        SetupSigningKeys(_signingKeyRS256);
        SetupEncryptionKeys(agnosticKey);

        JsonWebKey? capturedEncryptionKey = null;
        string? capturedAlg = null;
        _jwtCreator
            .Setup(c => c.IssueAsync(token, _signingKeyRS256, agnosticKey, It.IsAny<string>(), ContentEnc))
            .Callback<JsonWebToken, JsonWebKey, JsonWebKey?, string, string>((_, _, enc, alg, _) =>
            {
                capturedEncryptionKey = enc;
                capturedAlg = alg;
            })
            .ReturnsAsync(EncodedJwt);

        await _formatter.FormatAsync(SingleIssuer.Tenant, token, client: null, Encrypt(EncryptionAlgorithms.KeyManagement.RsaOaep256));

        Assert.Same(agnosticKey, capturedEncryptionKey);
        Assert.Equal(EncryptionAlgorithms.KeyManagement.RsaOaep256, capturedAlg);
    }

    [Fact]
    public async Task FormatAsync_Encrypt_WithUnmatchedPolicyAlgorithm_Throws()
    {
        var token = TokenWith();
        SetupSigningKeys(_signingKeyRS256);
        // Declares RSA-OAEP only
        SetupEncryptionKeys(_encryptionKey);

        await Assert.ThrowsAsync<InvalidOperationException>(
            async () => await _formatter.FormatAsync(SingleIssuer.Tenant, token, client: null, Encrypt(EncryptionAlgorithms.KeyManagement.RsaOaep256)));
    }

    [Fact]
    public async Task FormatAsync_Encrypt_SelectsEncryptionKeyByPolicyAlgorithm()
    {
        var token = TokenWith();
        var rsaOaepKey = new RsaJsonWebKey
        {
            KeyId = "enc-oaep",
            Algorithm = EncryptionAlgorithms.KeyManagement.RsaOaep,
        };
        var rsaOaep256Key = new RsaJsonWebKey
        {
            KeyId = "enc-oaep256",
            Algorithm = EncryptionAlgorithms.KeyManagement.RsaOaep256,
        };
        SetupSigningKeys(_signingKeyRS256);
        // RSA-OAEP first, RSA-OAEP-256 second
        SetupEncryptionKeys(rsaOaepKey, rsaOaep256Key);

        JsonWebKey? capturedEncryptionKey = null;
        _jwtCreator
            .Setup(c => c.IssueAsync(token, _signingKeyRS256, It.IsAny<JsonWebKey?>(), It.IsAny<string>(), ContentEnc))
            .Callback<JsonWebToken, JsonWebKey, JsonWebKey?, string, string>((_, _, enc, _, _) => capturedEncryptionKey = enc)
            .ReturnsAsync(EncodedJwt);

        await _formatter.FormatAsync(SingleIssuer.Tenant, token, client: null, Encrypt(EncryptionAlgorithms.KeyManagement.RsaOaep256));

        Assert.Same(rsaOaep256Key, capturedEncryptionKey);
    }

    [Fact]
    public async Task FormatAsync_Encrypt_WithPinnedEncryptionKeyId_SelectsThatKey()
    {
        var token = TokenWith();
        var otherEncryptionKey = new RsaJsonWebKey
        {
            KeyId = "enc-key-2",
            Algorithm = EncryptionAlgorithms.KeyManagement.RsaOaep256,
        };
        SetupSigningKeys(_signingKeyRS256);
        SetupEncryptionKeys(_encryptionKey, otherEncryptionKey);

        JsonWebKey? capturedEncryptionKey = null;
        _jwtCreator
            .Setup(c => c.IssueAsync(token, _signingKeyRS256, It.IsAny<JsonWebKey?>(), It.IsAny<string>(), ContentEnc))
            .Callback<JsonWebToken, JsonWebKey, JsonWebKey?, string, string>((_, _, enc, _, _) => capturedEncryptionKey = enc)
            .ReturnsAsync(EncodedJwt);

        await _formatter.FormatAsync(SingleIssuer.Tenant, token, client: null, Encrypt(keyId: "enc-key-2"));

        Assert.Same(otherEncryptionKey, capturedEncryptionKey);
    }

    [Fact]
    public async Task FormatAsync_Encrypt_PassesPolicyContentEncryptionAlgorithm()
    {
        var token = TokenWith();
        SetupSigningKeys(_signingKeyRS256);
        SetupEncryptionKeys(_encryptionKey);

        var policy = new ServiceJwtEncryption(
            Encrypt: true,
            KeyManagementAlgorithm: null,
            KeyId: null,
            EncryptionAlgorithms.ContentEncryption.Aes128Gcm);

        string? capturedEnc = null;
        _jwtCreator
            .Setup(c => c.IssueAsync(token, _signingKeyRS256, _encryptionKey, It.IsAny<string>(), It.IsAny<string>()))
            .Callback<JsonWebToken, JsonWebKey, JsonWebKey?, string, string>((_, _, _, _, enc) => capturedEnc = enc)
            .ReturnsAsync(EncodedJwt);

        await _formatter.FormatAsync(SingleIssuer.Tenant, token, client: null, policy);

        Assert.Equal(EncryptionAlgorithms.ContentEncryption.Aes128Gcm, capturedEnc);
    }

    [Fact]
    public async Task FormatAsync_PolicyCarriesKey_EncryptsToItWithoutResolvingServerKeys()
    {
        var token = TokenWith();
        SetupSigningKeys(_signingKeyRS256);

        var audienceKey = new RsaJsonWebKey { Modulus = TestKeyMaterial.Rsa2048Modulus, KeyId = "audience-enc" };
        var policy = Encrypt() with { Key = audienceKey };

        JsonWebKey? capturedEncryptionKey = null;
        _jwtCreator
            .Setup(c => c.IssueAsync(token, _signingKeyRS256, audienceKey, It.IsAny<string>(), It.IsAny<string>()))
            .Callback<JsonWebToken, JsonWebKey, JsonWebKey?, string, string>((_, _, enc, _, _) => capturedEncryptionKey = enc)
            .ReturnsAsync(EncodedJwt);

        var result = await _formatter.FormatAsync(SingleIssuer.Tenant, token, client: null, policy);

        Assert.Equal(EncodedJwt, result);
        Assert.Same(audienceKey, capturedEncryptionKey);
    }

    // RFC 8725 section 3.1 binds a key to one algorithm, and this key is the other party's.
    [Theory]
    [InlineData(EncryptionAlgorithms.KeyManagement.RsaOaep, EncryptionAlgorithms.KeyManagement.RsaOaep256)]
    [InlineData(EncryptionAlgorithms.KeyManagement.RsaOaep256, EncryptionAlgorithms.KeyManagement.RsaOaep)]
    public async Task FormatAsync_PolicyCarriesKeyDeclaringAnAlgorithm_EncryptsUnderThatAlgorithm(
        string declaredAlgorithm,
        string policyAlgorithm)
    {
        var token = TokenWith();
        SetupSigningKeys(_signingKeyRS256);

        var audienceKey = new RsaJsonWebKey { Modulus = TestKeyMaterial.Rsa2048Modulus, KeyId = "audience-enc", Algorithm = declaredAlgorithm };
        var policy = Encrypt(policyAlgorithm) with { Key = audienceKey };

        string? capturedAlgorithm = null;
        _jwtCreator
            .Setup(c => c.IssueAsync(token, _signingKeyRS256, audienceKey, It.IsAny<string>(), It.IsAny<string>()))
            .Callback<JsonWebToken, JsonWebKey, JsonWebKey?, string, string>((_, _, _, alg, _) => capturedAlgorithm = alg)
            .ReturnsAsync(EncodedJwt);

        await _formatter.FormatAsync(SingleIssuer.Tenant, token, client: null, policy);

        Assert.Equal(declaredAlgorithm, capturedAlgorithm);
    }

    [Fact]
    public async Task FormatAsync_EncryptRequired_WithNoEncryptionKey_Throws()
    {
        var token = TokenWith();
        SetupSigningKeys(_signingKeyRS256);
        SetupEncryptionKeys();

        await Assert.ThrowsAsync<InvalidOperationException>(
            async () => await _formatter.FormatAsync(SingleIssuer.Tenant, token, client: null, Encrypt()));
    }

    [Fact]
    public async Task FormatAsync_EncryptUnstated_WithNoEncryptionKey_SignsOnly()
    {
        var token = TokenWith();
        SetupSigningKeys(_signingKeyRS256);
        SetupEncryptionKeys();

        JsonWebKey? capturedEncryptionKey = null;
        _jwtCreator
            .Setup(c => c.IssueAsync(token, _signingKeyRS256, null, It.IsAny<string>(), It.IsAny<string>()))
            .Callback<JsonWebToken, JsonWebKey, JsonWebKey?, string, string>((_, _, enc, _, _) => capturedEncryptionKey = enc)
            .ReturnsAsync(EncodedJwt);

        var result = await _formatter.FormatAsync(SingleIssuer.Tenant, token, client: null, Unstated);

        Assert.Equal(EncodedJwt, result);
        Assert.Null(capturedEncryptionKey);
    }

    [Fact]
    public async Task FormatAsync_EncryptUnstated_WithEncryptionKey_Encrypts()
    {
        var token = TokenWith();
        SetupSigningKeys(_signingKeyRS256);
        SetupEncryptionKeys(_encryptionKey);

        JsonWebKey? capturedEncryptionKey = null;
        _jwtCreator
            .Setup(c => c.IssueAsync(token, _signingKeyRS256, _encryptionKey, It.IsAny<string>(), It.IsAny<string>()))
            .Callback<JsonWebToken, JsonWebKey, JsonWebKey?, string, string>((_, _, enc, _, _) => capturedEncryptionKey = enc)
            .ReturnsAsync(EncodedJwt);

        var result = await _formatter.FormatAsync(SingleIssuer.Tenant, token, client: null, Unstated);

        Assert.Equal(EncodedJwt, result);
        Assert.Same(_encryptionKey, capturedEncryptionKey);
    }

    [Fact]
    public async Task FormatAsync_Encrypt_WithUnknownPinnedEncryptionKeyId_Throws()
    {
        var token = TokenWith();
        SetupSigningKeys(_signingKeyRS256);
        SetupEncryptionKeys(_encryptionKey);

        await Assert.ThrowsAsync<InvalidOperationException>(
            async () => await _formatter.FormatAsync(SingleIssuer.Tenant, token, client: null, Encrypt(keyId: "missing-kid")));
    }

    // FAPI 1.0 Part 2 section 8.6.1 forbids RSA1_5 for JWE.
    [Theory]
    [InlineData(ClientSecurityProfile.Fapi1Advanced, "oaep")]
    [InlineData(ClientSecurityProfile.None, "pkcs1")]
    public async Task FormatAsync_AtAFapiTenant_NeverEncryptsWithRsa1_5(ClientSecurityProfile profile, string expectedKeyId)
    {
        var pkcs1 = new RsaJsonWebKey { Modulus = TestKeyMaterial.Rsa2048Modulus, KeyId = "pkcs1", Algorithm = EncryptionAlgorithms.KeyManagement.Rsa1_5 };
        var oaep = new RsaJsonWebKey { Modulus = TestKeyMaterial.Rsa2048Modulus, KeyId = "oaep", Algorithm = EncryptionAlgorithms.KeyManagement.RsaOaep256 };
        var tenant = new TestIssuer { DefaultSecurityProfile = profile }.ToTenant();
        // An algorithm the profile admits, since what is under test is the encryption key
        var signingKeyPs256 = new RsaJsonWebKey { Modulus = TestKeyMaterial.Rsa2048Modulus, KeyId = "sig-ps256", Algorithm = SigningAlgorithms.PS256 };
        SetupSigningKeys(signingKeyPs256);
        SetupEncryptionKeys(pkcs1, oaep);
        JsonWebKey? used = null;
        _jwtCreator
            .Setup(c => c.IssueAsync(It.IsAny<JsonWebToken>(), It.IsAny<JsonWebKey>(), It.IsAny<JsonWebKey?>(), It.IsAny<string>(), It.IsAny<string>()))
            .Callback<JsonWebToken, JsonWebKey, JsonWebKey?, string, string>((_, _, key, _, _) => used = key)
            .ReturnsAsync("issued");

        await _formatter.FormatAsync(tenant, TokenWith(SigningAlgorithms.PS256), client: null, Unstated);

        Assert.Equal(expectedKeyId, used?.KeyId);
    }
}
