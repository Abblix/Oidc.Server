// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Microsoft.Extensions.Logging;
using Abblix.Oidc.Server.Common.Constants;
using System;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Tokens.Formatters;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Moq;
using Xunit;
using JsonWebKey = Abblix.Jwt.JsonWebKey;
using Abblix.Oidc.Server.Features.MultiTenancy;


namespace Abblix.Oidc.Server.UnitTests.Features.Tokens.Formatters;

public class ClientJwtFormatterTests
{
    private const string ClientId = TestConstants.DefaultClientId;
    private const string EncodedJwt = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature";

    private readonly Mock<IJsonWebTokenCreator> _jwtCreator;
    private readonly Mock<IClientKeysProvider> _clientKeysProvider;
    private readonly Mock<IAuthServiceKeysProvider> _serviceKeysProvider;
    private readonly ClientJwtFormatter _formatter;
    private readonly RecordingLoggerFactory _loggers = new();

    private readonly JsonWebKey _signingKeyRS256;
    private readonly JsonWebKey _clientEncryptionKey;
    private readonly ClientInfo _clientInfo;

    private LogRecord RefusalLogged()
        => Assert.Single(
            _loggers.Entries,
            entry => entry.EventId.Id == LogEvents.TokenIssuance.ClientJwtFormatter.JwtNotIssued);

    private static ClientJwtEncryption UserInfoPolicy(ClientInfo client)
        => ClientJwtEncryption.ForUserInfo(client);

    private static ClientJwtEncryption LogoutTokenPolicy(ClientInfo client)
        => ClientJwtEncryption.ForIdentityToken(client);

    public ClientJwtFormatterTests()
    {
        _jwtCreator = new Mock<IJsonWebTokenCreator>(MockBehavior.Strict);
        _jwtCreator
            .Setup(c => c.EncryptedResponseAlgorithmsSupported)
            .Returns(
            [
                EncryptionAlgorithms.KeyManagement.Rsa1_5,
                EncryptionAlgorithms.KeyManagement.RsaOaep,
                EncryptionAlgorithms.KeyManagement.RsaOaep256,
                EncryptionAlgorithms.KeyManagement.EcdhEs,
            ]);
        _clientKeysProvider = new Mock<IClientKeysProvider>(MockBehavior.Strict);
        _serviceKeysProvider = new Mock<IAuthServiceKeysProvider>(MockBehavior.Strict);

        _formatter = new ClientJwtFormatter(
            _loggers.CreateLogger<ClientJwtFormatter>(),
            new ProfiledJwtIssuer(_jwtCreator.Object, TestEncryptionAlgorithms.Every),
            new ClientEncryptionKeyResolver(
                new ProfiledJwtIssuer(_jwtCreator.Object, TestEncryptionAlgorithms.Every), _clientKeysProvider.Object, TimeProvider.System, TestEncryptionAlgorithms.Every, Mock.Of<Abblix.Oidc.Server.Features.ClientInformation.IClientSecretEncryptor>()),
            _serviceKeysProvider.Object, Abblix.Oidc.Server.UnitTests.TestInfrastructure.TestSigningAlgorithms.Registered);

        _signingKeyRS256 = new RsaJsonWebKey { Modulus = TestKeyMaterial.Rsa2048Modulus, KeyId = "sig-rs256", Algorithm = SigningAlgorithms.RS256 };
        _clientEncryptionKey = new RsaJsonWebKey { Modulus = TestKeyMaterial.Rsa2048Modulus, KeyId = "client-enc", Algorithm = EncryptionAlgorithms.KeyManagement.RsaOaep };
        _clientInfo = new ClientInfo(ClientId);
    }

    [Fact]
    public async Task FormatAsync_ShouldUseServiceSigningKey()
    {
        var token = new JsonWebToken
        {
            Header = { Algorithm = SigningAlgorithms.RS256 },
            Payload = { Subject = "user123", Audiences = [ClientId] }
        };

        JsonWebKey? capturedSigningKey = null;

        _serviceKeysProvider
            .Setup(p => p.GetSigningKeys(TestTenant.Matched, true))
            .Returns(new[] { _signingKeyRS256 }.ToAsyncEnumerable());

        _clientKeysProvider
            .Setup(p => p.GetEncryptionKeys(_clientInfo))
            .Returns(AsyncEnumerable.Empty<JsonWebKey>());

        _jwtCreator
            .Setup(c => c.IssueAsync(token, It.IsAny<JsonWebKey>(), It.IsAny<JsonWebKey?>(), It.IsAny<string>(), It.IsAny<string>()))
            .Callback<JsonWebToken, JsonWebKey, JsonWebKey?, string, string>((_, sig, _, _, _) => capturedSigningKey = sig)
            .ReturnsAsync(EncodedJwt);

        await _formatter.FormatAsync(SingleIssuer.Tenant, token, _clientInfo, UserInfoPolicy(_clientInfo));

        Assert.Same(_signingKeyRS256, capturedSigningKey);
    }

    [Fact]
    public async Task FormatAsync_WithClientEncryptionKey_ShouldEncryptToken()
    {
        var token = new JsonWebToken
        {
            Header = { Algorithm = SigningAlgorithms.RS256, Type = JsonWebTokenTypes.LogoutToken },
            Payload = { Subject = "user123", Audiences = [ClientId] }
        };

        JsonWebKey? capturedEncryptionKey = null;

        _serviceKeysProvider
            .Setup(p => p.GetSigningKeys(TestTenant.Matched, true))
            .Returns(new[] { _signingKeyRS256 }.ToAsyncEnumerable());

        _clientKeysProvider
            .Setup(p => p.GetEncryptionKeys(_clientInfo))
            .Returns(new[] { _clientEncryptionKey }.ToAsyncEnumerable());

        _jwtCreator
            .Setup(c => c.IssueAsync(token, It.IsAny<JsonWebKey>(), It.IsAny<JsonWebKey?>(), It.IsAny<string>(), It.IsAny<string>()))
            .Callback<JsonWebToken, JsonWebKey, JsonWebKey?, string, string>((_, _, enc, _, _) => capturedEncryptionKey = enc)
            .ReturnsAsync(EncodedJwt);

        _clientInfo.IdentityTokenEncryptedResponseAlgorithm = EncryptionAlgorithms.KeyManagement.RsaOaep;

        await _formatter.FormatAsync(SingleIssuer.Tenant, token, _clientInfo, LogoutTokenPolicy(_clientInfo));

        Assert.Same(_clientEncryptionKey, capturedEncryptionKey);
    }

    [Fact]
    public async Task FormatAsync_WithoutClientEncryptionKey_ShouldCreateUnencryptedToken()
    {
        var token = new JsonWebToken
        {
            Header = { Algorithm = SigningAlgorithms.RS256, Type = JsonWebTokenTypes.LogoutToken },
            Payload = { Subject = "user123", Audiences = [ClientId] }
        };

        JsonWebKey? capturedEncryptionKey = null;

        _serviceKeysProvider
            .Setup(p => p.GetSigningKeys(TestTenant.Matched, true))
            .Returns(new[] { _signingKeyRS256 }.ToAsyncEnumerable());

        _clientKeysProvider
            .Setup(p => p.GetEncryptionKeys(_clientInfo))
            .Returns(AsyncEnumerable.Empty<JsonWebKey>());

        _jwtCreator
            .Setup(c => c.IssueAsync(token, It.IsAny<JsonWebKey>(), It.IsAny<JsonWebKey?>(), It.IsAny<string>(), It.IsAny<string>()))
            .Callback<JsonWebToken, JsonWebKey, JsonWebKey?, string, string>((_, _, enc, _, _) => capturedEncryptionKey = enc)
            .ReturnsAsync(EncodedJwt);

        await _formatter.FormatAsync(SingleIssuer.Tenant, token, _clientInfo, LogoutTokenPolicy(_clientInfo));

        Assert.Null(capturedEncryptionKey);
    }

    [Fact]
    public async Task FormatAsync_ShouldReturnEncodedJwt()
    {
        var token = new JsonWebToken
        {
            Header = { Algorithm = SigningAlgorithms.RS256 },
            Payload = { Subject = "user123", Audiences = [ClientId] }
        };

        _serviceKeysProvider
            .Setup(p => p.GetSigningKeys(TestTenant.Matched, true))
            .Returns(new[] { _signingKeyRS256 }.ToAsyncEnumerable());

        _clientKeysProvider
            .Setup(p => p.GetEncryptionKeys(_clientInfo))
            .Returns(AsyncEnumerable.Empty<JsonWebKey>());

        _jwtCreator
            .Setup(c => c.IssueAsync(token, _signingKeyRS256, null, It.IsAny<string>(), It.IsAny<string>()))
            .ReturnsAsync(EncodedJwt);

        var result = await _formatter.FormatAsync(SingleIssuer.Tenant, token, _clientInfo, UserInfoPolicy(_clientInfo));

        Assert.Equal(EncodedJwt, result);
    }

    [Fact]
    public async Task FormatAsync_ForLogoutToken_ShouldProduceSignedAndEncryptedJwt()
    {
        var token = new JsonWebToken
        {
            Header = { Algorithm = SigningAlgorithms.RS256, Type = JsonWebTokenTypes.LogoutToken },
            Payload =
            {
                JwtId = Guid.NewGuid().ToString("N"),
                Subject = "user123",
                Issuer = "https://auth.example.com",
                Audiences = [ClientId],
                IssuedAt = TimeProvider.System.GetUtcNow(),
                ExpiresAt = TimeProvider.System.GetUtcNow().AddMinutes(5),
                AuthenticationTime = TimeProvider.System.GetUtcNow().AddMinutes(-1),
            }
        };

        _serviceKeysProvider
            .Setup(p => p.GetSigningKeys(TestTenant.Matched, true))
            .Returns(new[] { _signingKeyRS256 }.ToAsyncEnumerable());

        _clientKeysProvider
            .Setup(p => p.GetEncryptionKeys(_clientInfo))
            .Returns(new[] { _clientEncryptionKey }.ToAsyncEnumerable());

        _jwtCreator
            .Setup(c => c.IssueAsync(token, _signingKeyRS256, _clientEncryptionKey, It.IsAny<string>(), It.IsAny<string>()))
            .ReturnsAsync(EncodedJwt);

        _clientInfo.IdentityTokenEncryptedResponseAlgorithm = EncryptionAlgorithms.KeyManagement.RsaOaep;

        var result = await _formatter.FormatAsync(SingleIssuer.Tenant, token, _clientInfo, LogoutTokenPolicy(_clientInfo));

        Assert.Equal(EncodedJwt, result);
        _serviceKeysProvider.Verify(p => p.GetSigningKeys(TestTenant.Matched, true), Times.Once);
        _clientKeysProvider.Verify(p => p.GetEncryptionKeys(_clientInfo), Times.Once);
        _jwtCreator.Verify(c => c.IssueAsync(token, _signingKeyRS256, _clientEncryptionKey, It.IsAny<string>(), It.IsAny<string>()), Times.Once);
    }

    [Fact]
    public async Task FormatAsync_ForLogoutToken_ShouldProduceSignedJwt()
    {
        var token = new JsonWebToken
        {
            Header = { Algorithm = SigningAlgorithms.RS256, Type = JsonWebTokenTypes.LogoutToken },
            Payload =
            {
                JwtId = Guid.NewGuid().ToString("N"),
                Subject = "user123",
                Issuer = "https://auth.example.com",
                Audiences = [ClientId],
                IssuedAt = TimeProvider.System.GetUtcNow(),
                ExpiresAt = TimeProvider.System.GetUtcNow().AddMinutes(5),
            }
        };

        _serviceKeysProvider
            .Setup(p => p.GetSigningKeys(TestTenant.Matched, true))
            .Returns(new[] { _signingKeyRS256 }.ToAsyncEnumerable());

        _clientKeysProvider
            .Setup(p => p.GetEncryptionKeys(_clientInfo))
            .Returns(AsyncEnumerable.Empty<JsonWebKey>());

        _jwtCreator
            .Setup(c => c.IssueAsync(token, _signingKeyRS256, null, It.IsAny<string>(), It.IsAny<string>()))
            .ReturnsAsync(EncodedJwt);

        var result = await _formatter.FormatAsync(SingleIssuer.Tenant, token, _clientInfo, LogoutTokenPolicy(_clientInfo));

        Assert.Equal(EncodedJwt, result);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task FormatAsync_AnAlgorithmNoTenantKeyProduces_IsRefused(bool anotherKey)
    {
        var token = new JsonWebToken
        {
            Header = { Algorithm = SigningAlgorithms.ES256 },
            Payload = { Subject = "user123", Audiences = [ClientId] }
        };
        _serviceKeysProvider
            .Setup(p => p.GetSigningKeys(TestTenant.Matched, true))
            .Returns((anotherKey ? new[] { _signingKeyRS256 } : []).ToAsyncEnumerable());

        var result = await _formatter.FormatAsync(SingleIssuer.Tenant, token, _clientInfo, UserInfoPolicy(_clientInfo));

        Assert.True(result.TryGetFailure(out var refusal));
        Assert.Equal(ErrorCodes.UnauthorizedClient, refusal.Error);
        Assert.Equal(
            ClientJwtRefusalCause.NoTenantSigningKey,
            Assert.IsType<ClientJwtRefusal>(refusal).Cause);
        Assert.Equal(LogLevel.Error, RefusalLogged().Level);
    }

    // FAPI 2.0 section 5.4.1 admits PS256, ES256 and EdDSA only, so an unsigned token is refused too.
    [Theory]
    [InlineData(SigningAlgorithms.RS256)]
    [InlineData(SigningAlgorithms.None)]
    [InlineData(null)]
    public async Task FormatAsync_AnAlgorithmTheProfileDoesNotAdmit_IsRefused(string? algorithm)
    {
        var token = new JsonWebToken
        {
            Header = { Algorithm = algorithm },
            Payload = { Subject = "user123", Audiences = [ClientId] }
        };
        var client = new ClientInfo(ClientId) { SecurityProfile = ClientSecurityProfile.Fapi2 };
        _serviceKeysProvider
            .Setup(p => p.GetSigningKeys(TestTenant.Matched, true))
            .Returns(new[] { _signingKeyRS256 }.ToAsyncEnumerable());

        var result = await _formatter.FormatAsync(SingleIssuer.Tenant, token, client, UserInfoPolicy(client));

        Assert.True(result.TryGetFailure(out var refusal));
        Assert.Equal(ErrorCodes.UnauthorizedClient, refusal.Error);
        Assert.Equal(
            ClientJwtRefusalCause.AlgorithmOutsideProfile,
            Assert.IsType<ClientJwtRefusal>(refusal).Cause);
        Assert.Equal(LogLevel.Warning, RefusalLogged().Level);
    }

    // FAPI 1.0 Part 2 section 8.6.1 forbids RSA1_5 for JWE.
    [Theory]
    [InlineData(ClientSecurityProfile.Fapi1Advanced, "oaep", EncryptionAlgorithms.KeyManagement.RsaOaep256)]
    [InlineData(null, "pkcs1", EncryptionAlgorithms.KeyManagement.Rsa1_5)]
    public async Task FormatAsync_UnderFapi1Advanced_NeverEncryptsWithRsa1_5(
        ClientSecurityProfile? profile, string expectedKeyId, string expectedAlgorithm)
    {
        var token = new JsonWebToken
        {
            Header = { Algorithm = SigningAlgorithms.PS256 },
            Payload = { Subject = "user123", Audiences = [ClientId] },
        };
        var client = new ClientInfo(ClientId) { SecurityProfile = profile, UserInfoEncryptedResponseAlgorithm = expectedAlgorithm };
        var pkcs1 = new RsaJsonWebKey { Modulus = TestKeyMaterial.Rsa2048Modulus, KeyId = "pkcs1", Algorithm = EncryptionAlgorithms.KeyManagement.Rsa1_5 };
        var oaep = new RsaJsonWebKey { Modulus = TestKeyMaterial.Rsa2048Modulus, KeyId = "oaep", Algorithm = EncryptionAlgorithms.KeyManagement.RsaOaep256 };
        var signing = new RsaJsonWebKey { Modulus = TestKeyMaterial.Rsa2048Modulus, KeyId = "sig", Algorithm = SigningAlgorithms.PS256 };
        JsonWebKey? usedKey = null;
        string? usedAlgorithm = null;

        _serviceKeysProvider
            .Setup(p => p.GetSigningKeys(TestTenant.Matched, true))
            .Returns(new[] { signing }.ToAsyncEnumerable());
        _clientKeysProvider
            .Setup(p => p.GetEncryptionKeys(client))
            .Returns(new JsonWebKey[] { pkcs1, oaep }.ToAsyncEnumerable());
        _jwtCreator
            .Setup(c => c.IssueAsync(token, It.IsAny<JsonWebKey>(), It.IsAny<JsonWebKey?>(), It.IsAny<string>(), It.IsAny<string>()))
            .Callback<JsonWebToken, JsonWebKey, JsonWebKey?, string, string>(
                (_, _, key, algorithm, _) => (usedKey, usedAlgorithm) = (key, algorithm))
            .ReturnsAsync(EncodedJwt);

        await _formatter.FormatAsync(SingleIssuer.Tenant, token, client, UserInfoPolicy(client));

        Assert.Equal(expectedKeyId, usedKey?.KeyId);
        Assert.Equal(expectedAlgorithm, usedAlgorithm);
    }

    [Theory]
    [InlineData(SigningAlgorithms.RS256)]
    [InlineData(EncryptionAlgorithms.KeyManagement.EcdhEs)]
    [InlineData("A-NAME-NOTHING-REGISTERS")]
    public async Task FormatAsync_ClientSetLeadsWithAKeyNothingEncryptsTo_EncryptsToTheNextOne(string firstKeyAlgorithm)
    {
        var token = new JsonWebToken
        {
            Header = { Algorithm = SigningAlgorithms.PS256 },
            Payload = { Subject = "user123", Audiences = [ClientId] },
        };
        var unusable = new RsaJsonWebKey { Modulus = TestKeyMaterial.Rsa2048Modulus, KeyId = "first", Algorithm = firstKeyAlgorithm };
        var oaep = new RsaJsonWebKey { Modulus = TestKeyMaterial.Rsa2048Modulus, KeyId = "oaep", Algorithm = EncryptionAlgorithms.KeyManagement.RsaOaep256 };
        JsonWebKey? usedKey = null;
        string? usedAlgorithm = null;

        _serviceKeysProvider
            .Setup(p => p.GetSigningKeys(TestTenant.Matched, true))
            .Returns(new[] { new RsaJsonWebKey { Modulus = TestKeyMaterial.Rsa2048Modulus, KeyId = "sig", Algorithm = SigningAlgorithms.PS256 } }.ToAsyncEnumerable());
        _clientKeysProvider
            .Setup(p => p.GetEncryptionKeys(_clientInfo))
            .Returns(new JsonWebKey[] { unusable, oaep }.ToAsyncEnumerable());
        _jwtCreator
            .Setup(c => c.IssueAsync(token, It.IsAny<JsonWebKey>(), It.IsAny<JsonWebKey?>(), It.IsAny<string>(), It.IsAny<string>()))
            .Callback<JsonWebToken, JsonWebKey, JsonWebKey?, string, string>(
                (_, _, key, algorithm, _) => (usedKey, usedAlgorithm) = (key, algorithm))
            .ReturnsAsync(EncodedJwt);

        _clientInfo.UserInfoEncryptedResponseAlgorithm = EncryptionAlgorithms.KeyManagement.RsaOaep256;

        await _formatter.FormatAsync(SingleIssuer.Tenant, token, _clientInfo, UserInfoPolicy(_clientInfo));

        Assert.Same(oaep, usedKey);
        Assert.Equal(EncryptionAlgorithms.KeyManagement.RsaOaep256, usedAlgorithm);
    }

    [Theory]
    [InlineData("ec")]
    [InlineData("oct")]
    public async Task FormatAsync_AKeyDeclaringNoAlgorithmTheDefaultDoesNotFit_IsPassedOver(string firstKey)
    {
        var token = new JsonWebToken
        {
            Header = { Algorithm = SigningAlgorithms.PS256 },
            Payload = { Subject = "user123", Audiences = [ClientId] },
        };
        JsonWebKey unusable = firstKey == "ec"
            ? new EllipticCurveJsonWebKey { KeyId = "first", Curve = EllipticCurveTypes.P256 }
            : new OctetJsonWebKey { KeyId = "first" };
        var rsa = new RsaJsonWebKey { Modulus = TestKeyMaterial.Rsa2048Modulus, KeyId = "rsa" };
        JsonWebKey? usedKey = null;
        string? usedAlgorithm = null;

        _serviceKeysProvider
            .Setup(p => p.GetSigningKeys(TestTenant.Matched, true))
            .Returns(new[] { new RsaJsonWebKey { Modulus = TestKeyMaterial.Rsa2048Modulus, KeyId = "sig", Algorithm = SigningAlgorithms.PS256 } }.ToAsyncEnumerable());
        _clientKeysProvider
            .Setup(p => p.GetEncryptionKeys(_clientInfo))
            .Returns(new[] { unusable, rsa }.ToAsyncEnumerable());
        _jwtCreator
            .Setup(c => c.IssueAsync(token, It.IsAny<JsonWebKey>(), It.IsAny<JsonWebKey?>(), It.IsAny<string>(), It.IsAny<string>()))
            .Callback<JsonWebToken, JsonWebKey, JsonWebKey?, string, string>(
                (_, _, key, algorithm, _) => (usedKey, usedAlgorithm) = (key, algorithm))
            .ReturnsAsync(EncodedJwt);

        _clientInfo.UserInfoEncryptedResponseAlgorithm = EncryptionAlgorithms.KeyManagement.RsaOaep256;

        await _formatter.FormatAsync(SingleIssuer.Tenant, token, _clientInfo, UserInfoPolicy(_clientInfo));

        Assert.Same(rsa, usedKey);
        Assert.Equal(EncryptionAlgorithms.KeyManagement.RsaOaep256, usedAlgorithm);
    }

    // OpenID Connect Dynamic Client Registration 1.0 section 2: "The default, if omitted, is that no
    // encryption is performed."
    [Theory]
    [InlineData(null)]
    [InlineData(SigningAlgorithms.RS256)]
    public async Task FormatAsync_NoRegisteredAlgorithm_SignsOnlyWhateverTheKeys(string? keyAlgorithm)
    {
        var token = new JsonWebToken
        {
            Header = { Algorithm = SigningAlgorithms.RS256 },
            Payload = { Subject = "user123", Audiences = [ClientId] },
        };
        JsonWebKey? usedKey = new RsaJsonWebKey();
        _serviceKeysProvider
            .Setup(p => p.GetSigningKeys(TestTenant.Matched, true))
            .Returns(new[] { _signingKeyRS256 }.ToAsyncEnumerable());
        _clientKeysProvider
            .Setup(p => p.GetEncryptionKeys(_clientInfo))
            .Returns(new JsonWebKey[] { new RsaJsonWebKey { Modulus = TestKeyMaterial.Rsa2048Modulus, KeyId = "k", Algorithm = keyAlgorithm } }.ToAsyncEnumerable());
        _jwtCreator
            .Setup(c => c.IssueAsync(token, It.IsAny<JsonWebKey>(), It.IsAny<JsonWebKey?>(), It.IsAny<string>(), It.IsAny<string>()))
            .Callback<JsonWebToken, JsonWebKey, JsonWebKey?, string, string>((_, _, key, _, _) => usedKey = key)
            .ReturnsAsync(EncodedJwt);

        var result = await _formatter.FormatAsync(SingleIssuer.Tenant, token, _clientInfo, LogoutTokenPolicy(_clientInfo));

        Assert.True(result.TryGetSuccess(out _));
        Assert.Null(usedKey);
    }

    [Fact]
    public async Task FormatAsync_EncryptsUnderTheRegisteredAlgorithm_ToTheFirstKeyThatCarriesIt()
    {
        var token = new JsonWebToken
        {
            Header = { Algorithm = SigningAlgorithms.RS256 },
            Payload = { Subject = "user123", Audiences = [ClientId] },
        };
        var other = new RsaJsonWebKey { Modulus = TestKeyMaterial.Rsa2048Modulus, KeyId = "other", Algorithm = EncryptionAlgorithms.KeyManagement.RsaOaep };
        var ec = new EllipticCurveJsonWebKey { KeyId = "ec", Curve = EllipticCurveTypes.P256 };
        var rsa = new RsaJsonWebKey { Modulus = TestKeyMaterial.Rsa2048Modulus, KeyId = "rsa" };
        JsonWebKey? usedKey = null;
        string? usedAlgorithm = null;
        _serviceKeysProvider
            .Setup(p => p.GetSigningKeys(TestTenant.Matched, true))
            .Returns(new[] { _signingKeyRS256 }.ToAsyncEnumerable());
        _clientKeysProvider
            .Setup(p => p.GetEncryptionKeys(_clientInfo))
            .Returns(new JsonWebKey[] { other, ec, rsa }.ToAsyncEnumerable());
        _jwtCreator
            .Setup(c => c.IssueAsync(token, It.IsAny<JsonWebKey>(), It.IsAny<JsonWebKey?>(), It.IsAny<string>(), It.IsAny<string>()))
            .Callback<JsonWebToken, JsonWebKey, JsonWebKey?, string, string>(
                (_, _, key, algorithm, _) => (usedKey, usedAlgorithm) = (key, algorithm))
            .ReturnsAsync(EncodedJwt);
        _clientInfo.IdentityTokenEncryptedResponseAlgorithm = EncryptionAlgorithms.KeyManagement.RsaOaep256;

        await _formatter.FormatAsync(SingleIssuer.Tenant, token, _clientInfo, LogoutTokenPolicy(_clientInfo));

        Assert.Same(rsa, usedKey);
        Assert.Equal(EncryptionAlgorithms.KeyManagement.RsaOaep256, usedAlgorithm);
    }

    // An ID token stays a Nested JWT (OpenID Connect Core 1.0 section 2); a UserInfo response may be
    // encrypted without being signed (section 5.3.2).
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task FormatAsync_AnUnsignedEncryptedJwt_TakesTheFormItsSpecificationNames(bool userInfo)
    {
        var token = new JsonWebToken
        {
            Header = { Algorithm = SigningAlgorithms.None },
            Payload = { Subject = "user123", Audiences = [ClientId] },
        };
        var rsa = new RsaJsonWebKey { Modulus = TestKeyMaterial.Rsa2048Modulus, KeyId = "rsa" };
        var nested = false;
        var claimsSet = false;
        _serviceKeysProvider
            .Setup(p => p.GetSigningKeys(TestTenant.Matched, true))
            .Returns(new[] { _signingKeyRS256 }.ToAsyncEnumerable());
        _clientKeysProvider
            .Setup(p => p.GetEncryptionKeys(_clientInfo))
            .Returns(new JsonWebKey[] { rsa }.ToAsyncEnumerable());
        _jwtCreator
            .Setup(c => c.IssueAsync(token, null, rsa, It.IsAny<string>(), It.IsAny<string>()))
            .Callback(() => nested = true)
            .ReturnsAsync(EncodedJwt);
        _jwtCreator
            .Setup(c => c.EncryptClaimsAsync(token, rsa, It.IsAny<string>(), It.IsAny<string>()))
            .Callback(() => claimsSet = true)
            .ReturnsAsync(EncodedJwt);
        _clientInfo.IdentityTokenEncryptedResponseAlgorithm = EncryptionAlgorithms.KeyManagement.RsaOaep256;
        _clientInfo.UserInfoEncryptedResponseAlgorithm = EncryptionAlgorithms.KeyManagement.RsaOaep256;

        await _formatter.FormatAsync(
            SingleIssuer.Tenant,
            token,
            _clientInfo,
            userInfo ? UserInfoPolicy(_clientInfo) : LogoutTokenPolicy(_clientInfo));

        Assert.Equal(!userInfo, nested);
        Assert.Equal(userInfo, claimsSet);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task FormatAsync_ARegisteredAlgorithmNoKeyCanBeUsedWith_IsRefused(bool keyDeclaringAnother)
    {
        var token = new JsonWebToken
        {
            Header = { Algorithm = SigningAlgorithms.RS256 },
            Payload = { Subject = "user123", Audiences = [ClientId] },
        };
        _serviceKeysProvider
            .Setup(p => p.GetSigningKeys(TestTenant.Matched, true))
            .Returns(new[] { _signingKeyRS256 }.ToAsyncEnumerable());
        _clientKeysProvider
            .Setup(p => p.GetEncryptionKeys(_clientInfo))
            .Returns((keyDeclaringAnother
                ? new JsonWebKey[] { new RsaJsonWebKey { Modulus = TestKeyMaterial.Rsa2048Modulus, KeyId = "other", Algorithm = EncryptionAlgorithms.KeyManagement.RsaOaep } }
                : []).ToAsyncEnumerable());
        _clientInfo.IdentityTokenEncryptedResponseAlgorithm = EncryptionAlgorithms.KeyManagement.RsaOaep256;

        var result = await _formatter.FormatAsync(SingleIssuer.Tenant, token, _clientInfo, LogoutTokenPolicy(_clientInfo));

        Assert.True(result.TryGetFailure(out var refusal));
        Assert.Equal(ErrorCodes.UnauthorizedClient, refusal.Error);
        Assert.Equal(
            ClientJwtRefusalCause.NoClientEncryptionKey,
            Assert.IsType<ClientJwtRefusal>(refusal).Cause);
        Assert.Equal(LogLevel.Warning, RefusalLogged().Level);
    }

    [Fact]
    public async Task FormatAsync_UnderFapi1Advanced_WithOnlyAnRsa1_5Key_Refuses()
    {
        var token = new JsonWebToken
        {
            Header = { Algorithm = SigningAlgorithms.PS256 },
            Payload = { Subject = "user123", Audiences = [ClientId] },
        };
        var client = new ClientInfo(ClientId)
        {
            SecurityProfile = ClientSecurityProfile.Fapi1Advanced,
            UserInfoEncryptedResponseAlgorithm = EncryptionAlgorithms.KeyManagement.RsaOaep256,
        };
        _serviceKeysProvider
            .Setup(p => p.GetSigningKeys(TestTenant.Matched, true))
            .Returns(new[] { new RsaJsonWebKey { Modulus = TestKeyMaterial.Rsa2048Modulus, KeyId = "sig", Algorithm = SigningAlgorithms.PS256 } }.ToAsyncEnumerable());
        _clientKeysProvider
            .Setup(p => p.GetEncryptionKeys(client))
            .Returns(new JsonWebKey[]
            {
                new RsaJsonWebKey { Modulus = TestKeyMaterial.Rsa2048Modulus, KeyId = "pkcs1", Algorithm = EncryptionAlgorithms.KeyManagement.Rsa1_5 },
            }.ToAsyncEnumerable());

        var result = await _formatter.FormatAsync(SingleIssuer.Tenant, token, client, UserInfoPolicy(client));

        // A refusal the caller answers in its own protocol, not a server error
        Assert.True(result.TryGetFailure(out _));
    }

    // The default is A128CBC-HS256: OpenID Connect Dynamic Client Registration 1.0 section 2,
    // RFC 9701 section 6 and JARM section 3.
    [Theory]
    [InlineData("id_token")]
    [InlineData("userinfo")]
    [InlineData("introspection")]
    [InlineData("authorization")]
    public async Task FormatAsync_AnAlgorithmRegisteredWithoutItsContentEncryption_TakesTheSpecificationsDefault(
        string response)
    {
        const string secret = "a-client-secret-kept-for-client_secret_jwt";
        var token = new JsonWebToken
        {
            Header = { Algorithm = SigningAlgorithms.RS256 },
            Payload = { Subject = "user123", Audiences = [ClientId] },
        };
        var client = new ClientInfo(ClientId)
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretJwt,
            ClientSecrets = [new ClientSecret { Value = secret, Sha512Hash = [1] }],
        };
        const string dir = EncryptionAlgorithms.KeyManagement.Dir;
        var policy = response switch
        {
            "id_token" => ClientJwtEncryption.ForIdentityToken(
                client with { IdentityTokenEncryptedResponseAlgorithm = dir }),
            "userinfo" => ClientJwtEncryption.ForUserInfo(client with { UserInfoEncryptedResponseAlgorithm = dir }),
            "introspection" => ClientJwtEncryption.ForIntrospection(
                client with { IntrospectionEncryptedResponseAlgorithm = dir }),
            "authorization" => ClientJwtEncryption.ForJarm(
                client with { AuthorizationEncryptedResponseAlgorithm = dir }),
            _ => throw new ArgumentOutOfRangeException(nameof(response), response, null),
        };
        JsonWebKey? usedKey = null;
        string? usedContentEncryption = null;
        _jwtCreator.Setup(c => c.EncryptedResponseAlgorithmsSupported).Returns([dir]);
        _serviceKeysProvider
            .Setup(p => p.GetSigningKeys(TestTenant.Matched, true))
            .Returns(new[] { _signingKeyRS256 }.ToAsyncEnumerable());
        _jwtCreator
            .Setup(c => c.IssueAsync(token, It.IsAny<JsonWebKey>(), It.IsAny<JsonWebKey?>(), It.IsAny<string>(), It.IsAny<string>()))
            .Callback<JsonWebToken, JsonWebKey, JsonWebKey?, string, string>(
                (_, _, key, _, contentEncryption) => (usedKey, usedContentEncryption) = (key, contentEncryption))
            .ReturnsAsync(EncodedJwt);

        await _formatter.FormatAsync(SingleIssuer.Tenant, token, client, policy);

        Assert.Equal(EncryptionAlgorithms.ContentEncryption.Aes128CbcHmacSha256, usedContentEncryption);
        var octet = Assert.IsType<OctetJsonWebKey>(usedKey);
        Assert.Equal(SHA256.HashData(Encoding.UTF8.GetBytes(secret)), octet.KeyValue);
    }
}
