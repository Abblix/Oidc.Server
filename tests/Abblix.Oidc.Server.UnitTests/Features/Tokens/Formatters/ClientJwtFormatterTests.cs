// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Tokens.Formatters;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Moq;
using Xunit;
using JsonWebKey = Abblix.Jwt.JsonWebKey;

// These tests deliberately exercise the obsolete type-dispatch FormatAsync(token, clientInfo) overload to lock its
// back-compat behavior (it now delegates to the policy overload via the token's header type).
#pragma warning disable CS0618

namespace Abblix.Oidc.Server.UnitTests.Features.Tokens.Formatters;

/// <summary>
/// Unit tests for <see cref="ClientJwtFormatter"/> verifying JWT formatting for client-issued tokens
/// per RFC 7519 (JWT), RFC 7515 (JWS), and RFC 7516 (JWE). Tests cover signing with service keys,
/// optional encryption with client keys, and integration with ClientInfo.
/// </summary>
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

        var options = Options.Create(new OidcOptions());
        _formatter = new ClientJwtFormatter(
            _jwtCreator.Object,
            _clientKeysProvider.Object,
            _serviceKeysProvider.Object,
            options,
            new ClientEncryptionKeyResolver(
                _jwtCreator.Object, _clientKeysProvider.Object, TimeProvider.System, TestEncryptionAlgorithms.Every),
            _loggers.CreateLogger<ClientJwtFormatter>());

        _signingKeyRS256 = new RsaJsonWebKey { KeyId = "sig-rs256", Algorithm = SigningAlgorithms.RS256 };
        _clientEncryptionKey = new RsaJsonWebKey { KeyId = "client-enc", Algorithm = EncryptionAlgorithms.KeyManagement.RsaOaep };
        _clientInfo = new ClientInfo(ClientId);
    }

    /// <summary>
    /// Verifies that FormatAsync uses auth service signing key matching JWT algorithm.
    /// Per RFC 7515, auth service signs all tokens issued to clients.
    /// Critical for JWT integrity and client trust.
    /// </summary>
    [Fact]
    public async Task FormatAsync_ShouldUseServiceSigningKey()
    {
        // Arrange
        var token = new JsonWebToken
        {
            Header = { Algorithm = SigningAlgorithms.RS256 },
            Payload = { Subject = "user123", Audiences = [ClientId] }
        };

        JsonWebKey? capturedSigningKey = null;

        _serviceKeysProvider
            .Setup(p => p.GetSigningKeys(true))
            .Returns(new[] { _signingKeyRS256 }.ToAsyncEnumerable());

        _clientKeysProvider
            .Setup(p => p.GetEncryptionKeys(_clientInfo))
            .Returns(AsyncEnumerable.Empty<JsonWebKey>());

        _jwtCreator
            .Setup(c => c.IssueAsync(token, It.IsAny<JsonWebKey>(), It.IsAny<JsonWebKey?>(), It.IsAny<string>(), It.IsAny<string>()))
            .Callback<JsonWebToken, JsonWebKey, JsonWebKey?, string, string>((_, sig, _, _, _) => capturedSigningKey = sig)
            .ReturnsAsync(EncodedJwt);

        // Act
        await _formatter.FormatAsync(token, _clientInfo);

        // Assert
        Assert.Same(_signingKeyRS256, capturedSigningKey);
    }

    /// <summary>
    /// Verifies that FormatAsync uses the client's encryption key when the client registered its algorithm.
    /// Client keys are retrieved from IClientKeysProvider based on ClientInfo.
    /// </summary>
    [Fact]
    public async Task FormatAsync_WithClientEncryptionKey_ShouldEncryptToken()
    {
        // Arrange
        _clientInfo.IdentityTokenEncryptedResponseAlgorithm = EncryptionAlgorithms.KeyManagement.RsaOaep;
        var token = new JsonWebToken
        {
            Header = { Algorithm = SigningAlgorithms.RS256, Type = JsonWebTokenTypes.LogoutToken },
            Payload = { Subject = "user123", Audiences = [ClientId] }
        };

        JsonWebKey? capturedEncryptionKey = null;

        _serviceKeysProvider
            .Setup(p => p.GetSigningKeys(true))
            .Returns(new[] { _signingKeyRS256 }.ToAsyncEnumerable());

        _clientKeysProvider
            .Setup(p => p.GetEncryptionKeys(_clientInfo))
            .Returns(new[] { _clientEncryptionKey }.ToAsyncEnumerable());

        _jwtCreator
            .Setup(c => c.IssueAsync(token, It.IsAny<JsonWebKey>(), It.IsAny<JsonWebKey?>(), It.IsAny<string>(), It.IsAny<string>()))
            .Callback<JsonWebToken, JsonWebKey, JsonWebKey?, string, string>((_, _, enc, _, _) => capturedEncryptionKey = enc)
            .ReturnsAsync(EncodedJwt);

        // Act
        await _formatter.FormatAsync(token, _clientInfo);

        // Assert
        Assert.Same(_clientEncryptionKey, capturedEncryptionKey);
    }

    /// <summary>
    /// Verifies that FormatAsync creates unencrypted token when client has no encryption keys.
    /// Ensures formatter gracefully handles clients without encryption support.
    /// </summary>
    [Fact]
    public async Task FormatAsync_WithoutClientEncryptionKey_ShouldCreateUnencryptedToken()
    {
        // Arrange
        var token = new JsonWebToken
        {
            Header = { Algorithm = SigningAlgorithms.RS256, Type = JsonWebTokenTypes.LogoutToken },
            Payload = { Subject = "user123", Audiences = [ClientId] }
        };

        JsonWebKey? capturedEncryptionKey = null;

        _serviceKeysProvider
            .Setup(p => p.GetSigningKeys(true))
            .Returns(new[] { _signingKeyRS256 }.ToAsyncEnumerable());

        _clientKeysProvider
            .Setup(p => p.GetEncryptionKeys(_clientInfo))
            .Returns(AsyncEnumerable.Empty<JsonWebKey>());

        _jwtCreator
            .Setup(c => c.IssueAsync(token, It.IsAny<JsonWebKey>(), It.IsAny<JsonWebKey?>(), It.IsAny<string>(), It.IsAny<string>()))
            .Callback<JsonWebToken, JsonWebKey, JsonWebKey?, string, string>((_, _, enc, _, _) => capturedEncryptionKey = enc)
            .ReturnsAsync(EncodedJwt);

        // Act
        await _formatter.FormatAsync(token, _clientInfo);

        // Assert
        Assert.Null(capturedEncryptionKey);
    }

    /// <summary>
    /// Verifies that FormatAsync returns encoded JWT string from IJsonWebTokenCreator.
    /// Ensures complete token formatting flow produces expected result.
    /// </summary>
    [Fact]
    public async Task FormatAsync_ShouldReturnEncodedJwt()
    {
        // Arrange
        var token = new JsonWebToken
        {
            Header = { Algorithm = SigningAlgorithms.RS256 },
            Payload = { Subject = "user123", Audiences = [ClientId] }
        };

        _serviceKeysProvider
            .Setup(p => p.GetSigningKeys(true))
            .Returns(new[] { _signingKeyRS256 }.ToAsyncEnumerable());

        _clientKeysProvider
            .Setup(p => p.GetEncryptionKeys(_clientInfo))
            .Returns(AsyncEnumerable.Empty<JsonWebKey>());

        _jwtCreator
            .Setup(c => c.IssueAsync(token, _signingKeyRS256, null, It.IsAny<string>(), It.IsAny<string>()))
            .ReturnsAsync(EncodedJwt);

        // Act
        var result = await _formatter.FormatAsync(token, _clientInfo);

        // Assert
        Assert.Equal(EncodedJwt, result);
    }

    /// <summary>
    /// The whole flow for a token this overload recognises: signed with the service key the header's algorithm
    /// selects, then encrypted to the client's published key under its registered algorithm. Its neighbours each check one collaborator; this
    /// one requires all three to have been asked, exactly once.
    /// </summary>
    [Fact]
    public async Task FormatAsync_ForLogoutToken_ShouldProduceSignedAndEncryptedJwt()
    {
        // Arrange
        _clientInfo.IdentityTokenEncryptedResponseAlgorithm = EncryptionAlgorithms.KeyManagement.RsaOaep;
        var token = new JsonWebToken
        {
            Header = { Algorithm = SigningAlgorithms.RS256, Type = JsonWebTokenTypes.LogoutToken },
            Payload =
            {
                JwtId = Guid.NewGuid().ToString("N"),
                Subject = "user123",
                Issuer = "https://auth.example.com",
                Audiences = [ClientId],
                IssuedAt = DateTimeOffset.UtcNow,
                ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(5),
                AuthenticationTime = DateTimeOffset.UtcNow.AddMinutes(-1),
            }
        };

        _serviceKeysProvider
            .Setup(p => p.GetSigningKeys(true))
            .Returns(new[] { _signingKeyRS256 }.ToAsyncEnumerable());

        _clientKeysProvider
            .Setup(p => p.GetEncryptionKeys(_clientInfo))
            .Returns(new[] { _clientEncryptionKey }.ToAsyncEnumerable());

        _jwtCreator
            .Setup(c => c.IssueAsync(token, _signingKeyRS256, _clientEncryptionKey, It.IsAny<string>(), It.IsAny<string>()))
            .ReturnsAsync(EncodedJwt);

        // Act
        var result = await _formatter.FormatAsync(token, _clientInfo);

        // Assert
        Assert.Equal(EncodedJwt, result);
        _serviceKeysProvider.Verify(p => p.GetSigningKeys(true), Times.Once);
        _clientKeysProvider.Verify(p => p.GetEncryptionKeys(_clientInfo), Times.Once);
        _jwtCreator.Verify(c => c.IssueAsync(token, _signingKeyRS256, _clientEncryptionKey, It.IsAny<string>(), It.IsAny<string>()), Times.Once);
    }

    /// <summary>
    /// Verifies JWT formatting for logout token per OpenID Connect Back-Channel Logout.
    /// Tests formatter correctly handles logout token type with client-specific configuration.
    /// </summary>
    [Fact]
    public async Task FormatAsync_ForLogoutToken_ShouldProduceSignedJwt()
    {
        // Arrange
        var token = new JsonWebToken
        {
            Header = { Algorithm = SigningAlgorithms.RS256, Type = JsonWebTokenTypes.LogoutToken },
            Payload =
            {
                JwtId = Guid.NewGuid().ToString("N"),
                Subject = "user123",
                Issuer = "https://auth.example.com",
                Audiences = [ClientId],
                IssuedAt = DateTimeOffset.UtcNow,
                ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(5),
            }
        };

        _serviceKeysProvider
            .Setup(p => p.GetSigningKeys(true))
            .Returns(new[] { _signingKeyRS256 }.ToAsyncEnumerable());

        _clientKeysProvider
            .Setup(p => p.GetEncryptionKeys(_clientInfo))
            .Returns(AsyncEnumerable.Empty<JsonWebKey>());

        _jwtCreator
            .Setup(c => c.IssueAsync(token, _signingKeyRS256, null, It.IsAny<string>(), It.IsAny<string>()))
            .ReturnsAsync(EncodedJwt);

        // Act
        var result = await _formatter.FormatAsync(token, _clientInfo);

        // Assert
        Assert.Equal(EncodedJwt, result);
    }

    /// <summary>
    /// Verifies that the obsolete overload selects the client's encryption metadata by JWT type: a token typed
    /// as a logout token uses <c>id_token_encrypted_response_*</c>, and a token carrying no type at all uses
    /// <c>userinfo_encrypted_response_*</c>. The encryption key here has no algorithm of its own, so the
    /// registered value is what reaches the JWT creator - with a key that names one, only the content
    /// encryption would tell the two apart.
    /// </summary>
    /// <remarks>
    /// The untyped arm covers the ID TOKEN as well, and that is the counter-intuitive part worth stating: an ID
    /// token carries no type of its own, so this overload cannot recognise it and gives it the userinfo
    /// registration rather than the id_token one. That is not a defect to fix here but the reason the overload
    /// is obsolete - inferring an encryption policy from a header no specification defines was never sound, and
    /// real issuance passes the policy explicitly.
    /// </remarks>
    [Fact]
    public async Task FormatAsync_SelectsEncryptionAlgorithmByTokenType()
    {
        // Arrange - distinct registered key-management AND content-encryption per token type.
        var clientInfo = new ClientInfo(ClientId)
        {
            IdentityTokenEncryptedResponseAlgorithm = EncryptionAlgorithms.KeyManagement.RsaOaep256,
            IdentityTokenEncryptedResponseEncryption = EncryptionAlgorithms.ContentEncryption.Aes128CbcHmacSha256,
            UserInfoEncryptedResponseAlgorithm = EncryptionAlgorithms.KeyManagement.RsaOaep,
            UserInfoEncryptedResponseEncryption = EncryptionAlgorithms.ContentEncryption.Aes256CbcHmacSha512,
        };
        var keyWithoutAlgorithm = new RsaJsonWebKey { KeyId = "enc" };

        _serviceKeysProvider
            .Setup(p => p.GetSigningKeys(true))
            .Returns(new[] { _signingKeyRS256 }.ToAsyncEnumerable());
        _clientKeysProvider
            .Setup(p => p.GetEncryptionKeys(clientInfo))
            .Returns(new[] { (JsonWebKey)keyWithoutAlgorithm }.ToAsyncEnumerable());

        string? capturedKeyAlgorithm = null;
        string? capturedContentEncryption = null;
        _jwtCreator
            .Setup(c => c.IssueAsync(It.IsAny<JsonWebToken>(), It.IsAny<JsonWebKey>(), It.IsAny<JsonWebKey?>(), It.IsAny<string>(), It.IsAny<string>()))
            .Callback<JsonWebToken, JsonWebKey, JsonWebKey?, string, string>((_, _, _, keyAlg, contentEnc) =>
            {
                capturedKeyAlgorithm = keyAlg;
                capturedContentEncryption = contentEnc;
            })
            .ReturnsAsync(EncodedJwt);

        // Act & Assert - a logout token is the one type this overload recognises, and it takes the id_token
        // encryption metadata (both alg and enc).
        var logoutToken = new JsonWebToken
        {
            Header = { Algorithm = SigningAlgorithms.RS256, Type = JsonWebTokenTypes.LogoutToken },
            Payload = { Audiences = [ClientId] },
        };
        await _formatter.FormatAsync(logoutToken, clientInfo);
        Assert.Equal(EncryptionAlgorithms.KeyManagement.RsaOaep256, capturedKeyAlgorithm);
        Assert.Equal(EncryptionAlgorithms.ContentEncryption.Aes128CbcHmacSha256, capturedContentEncryption);

        // Everything else falls to the default arm and uses the userinfo metadata: a UserInfo response, and an
        // ID TOKEN too, since it carries no type of its own.
        var untypedToken = new JsonWebToken
        {
            Header = { Algorithm = SigningAlgorithms.RS256 },
            Payload = { Audiences = [ClientId] },
        };
        await _formatter.FormatAsync(untypedToken, clientInfo);
        Assert.Equal(EncryptionAlgorithms.KeyManagement.RsaOaep, capturedKeyAlgorithm);
        Assert.Equal(EncryptionAlgorithms.ContentEncryption.Aes256CbcHmacSha512, capturedContentEncryption);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task FormatAsync_AnAlgorithmNoServerKeyProduces_IsRefused(bool anotherKey)
    {
        var token = new JsonWebToken
        {
            Header = { Algorithm = SigningAlgorithms.ES256 },
            Payload = { Subject = "user123", Audiences = [ClientId] }
        };
        _serviceKeysProvider
            .Setup(p => p.GetSigningKeys(true))
            .Returns((anotherKey ? new[] { _signingKeyRS256 } : []).ToAsyncEnumerable());

        var refused = await Assert.ThrowsAsync<ClientJwtRefusedException>(
            () => _formatter.FormatAsync(token, _clientInfo, UserInfoPolicy(_clientInfo)));

        var refusal = refused.Refusal;
        Assert.Equal(ErrorCodes.UnauthorizedClient, refusal.Error);
        Assert.Equal(ClientJwtRefusalCause.NoSigningKey, refusal.Cause);
        Assert.Equal(LogLevel.Error, RefusalLogged().Level);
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
        var unusable = new RsaJsonWebKey { KeyId = "first", Algorithm = firstKeyAlgorithm };
        var oaep = new RsaJsonWebKey { KeyId = "oaep", Algorithm = EncryptionAlgorithms.KeyManagement.RsaOaep256 };
        JsonWebKey? usedKey = null;
        string? usedAlgorithm = null;

        _serviceKeysProvider
            .Setup(p => p.GetSigningKeys(true))
            .Returns(new[] { new RsaJsonWebKey { KeyId = "sig", Algorithm = SigningAlgorithms.PS256 } }.ToAsyncEnumerable());
        _clientKeysProvider
            .Setup(p => p.GetEncryptionKeys(_clientInfo))
            .Returns(new JsonWebKey[] { unusable, oaep }.ToAsyncEnumerable());
        _jwtCreator
            .Setup(c => c.IssueAsync(token, It.IsAny<JsonWebKey>(), It.IsAny<JsonWebKey?>(), It.IsAny<string>(), It.IsAny<string>()))
            .Callback<JsonWebToken, JsonWebKey, JsonWebKey?, string, string>(
                (_, _, key, algorithm, _) => (usedKey, usedAlgorithm) = (key, algorithm))
            .ReturnsAsync(EncodedJwt);

        _clientInfo.UserInfoEncryptedResponseAlgorithm = EncryptionAlgorithms.KeyManagement.RsaOaep256;

        await _formatter.FormatAsync(token, _clientInfo, UserInfoPolicy(_clientInfo));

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
        var rsa = new RsaJsonWebKey { KeyId = "rsa" };
        JsonWebKey? usedKey = null;
        string? usedAlgorithm = null;

        _serviceKeysProvider
            .Setup(p => p.GetSigningKeys(true))
            .Returns(new[] { new RsaJsonWebKey { KeyId = "sig", Algorithm = SigningAlgorithms.PS256 } }.ToAsyncEnumerable());
        _clientKeysProvider
            .Setup(p => p.GetEncryptionKeys(_clientInfo))
            .Returns(new[] { unusable, rsa }.ToAsyncEnumerable());
        _jwtCreator
            .Setup(c => c.IssueAsync(token, It.IsAny<JsonWebKey>(), It.IsAny<JsonWebKey?>(), It.IsAny<string>(), It.IsAny<string>()))
            .Callback<JsonWebToken, JsonWebKey, JsonWebKey?, string, string>(
                (_, _, key, algorithm, _) => (usedKey, usedAlgorithm) = (key, algorithm))
            .ReturnsAsync(EncodedJwt);

        _clientInfo.UserInfoEncryptedResponseAlgorithm = EncryptionAlgorithms.KeyManagement.RsaOaep256;

        await _formatter.FormatAsync(token, _clientInfo, UserInfoPolicy(_clientInfo));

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
            .Setup(p => p.GetSigningKeys(true))
            .Returns(new[] { _signingKeyRS256 }.ToAsyncEnumerable());
        _clientKeysProvider
            .Setup(p => p.GetEncryptionKeys(_clientInfo))
            .Returns(new JsonWebKey[] { new RsaJsonWebKey { KeyId = "k", Algorithm = keyAlgorithm } }.ToAsyncEnumerable());
        _jwtCreator
            .Setup(c => c.IssueAsync(token, It.IsAny<JsonWebKey>(), It.IsAny<JsonWebKey?>(), It.IsAny<string>(), It.IsAny<string>()))
            .Callback<JsonWebToken, JsonWebKey, JsonWebKey?, string, string>((_, _, key, _, _) => usedKey = key)
            .ReturnsAsync(EncodedJwt);

        await _formatter.FormatAsync(token, _clientInfo, LogoutTokenPolicy(_clientInfo));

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
        var other = new RsaJsonWebKey { KeyId = "other", Algorithm = EncryptionAlgorithms.KeyManagement.RsaOaep };
        var ec = new EllipticCurveJsonWebKey { KeyId = "ec", Curve = EllipticCurveTypes.P256 };
        var rsa = new RsaJsonWebKey { KeyId = "rsa" };
        JsonWebKey? usedKey = null;
        string? usedAlgorithm = null;
        _serviceKeysProvider
            .Setup(p => p.GetSigningKeys(true))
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

        await _formatter.FormatAsync(token, _clientInfo, LogoutTokenPolicy(_clientInfo));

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
        var rsa = new RsaJsonWebKey { KeyId = "rsa" };
        var nested = false;
        var claimsSet = false;
        _serviceKeysProvider
            .Setup(p => p.GetSigningKeys(true))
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
            .Setup(p => p.GetSigningKeys(true))
            .Returns(new[] { _signingKeyRS256 }.ToAsyncEnumerable());
        _clientKeysProvider
            .Setup(p => p.GetEncryptionKeys(_clientInfo))
            .Returns((keyDeclaringAnother
                ? new JsonWebKey[] { new RsaJsonWebKey { KeyId = "other", Algorithm = EncryptionAlgorithms.KeyManagement.RsaOaep } }
                : []).ToAsyncEnumerable());
        _clientInfo.IdentityTokenEncryptedResponseAlgorithm = EncryptionAlgorithms.KeyManagement.RsaOaep256;

        var refused = await Assert.ThrowsAsync<ClientJwtRefusedException>(
            () => _formatter.FormatAsync(token, _clientInfo, LogoutTokenPolicy(_clientInfo)));

        var refusal = refused.Refusal;
        Assert.Equal(ErrorCodes.UnauthorizedClient, refusal.Error);
        Assert.Equal(ClientJwtRefusalCause.NoClientEncryptionKey, refusal.Cause);
        Assert.Equal(LogLevel.Warning, RefusalLogged().Level);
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
            .Setup(p => p.GetSigningKeys(true))
            .Returns(new[] { _signingKeyRS256 }.ToAsyncEnumerable());
        _jwtCreator
            .Setup(c => c.IssueAsync(token, It.IsAny<JsonWebKey>(), It.IsAny<JsonWebKey?>(), It.IsAny<string>(), It.IsAny<string>()))
            .Callback<JsonWebToken, JsonWebKey, JsonWebKey?, string, string>(
                (_, _, key, _, contentEncryption) => (usedKey, usedContentEncryption) = (key, contentEncryption))
            .ReturnsAsync(EncodedJwt);

        await _formatter.FormatAsync(token, client, policy);

        Assert.Equal(EncryptionAlgorithms.ContentEncryption.Aes128CbcHmacSha256, usedContentEncryption);
        var octet = Assert.IsType<OctetJsonWebKey>(usedKey);
        Assert.Equal(SHA256.HashData(Encoding.UTF8.GetBytes(secret)), octet.KeyValue);
    }

    /// <summary>
    /// A formatter built with the constructor of 2.4 encrypts to a published key declaring the registered algorithm or
    /// none, and refuses where there is none.
    /// </summary>
    [Theory]
    [InlineData(null, true)]
    [InlineData(EncryptionAlgorithms.KeyManagement.RsaOaep256, true)]
    [InlineData(EncryptionAlgorithms.KeyManagement.RsaOaep, false)]
    public async Task FormatAsync_WithoutTheResolver_EncryptsToAKeyOfTheRegisteredAlgorithmOnly(
        string? keyAlgorithm, bool encrypted)
    {
        var token = new JsonWebToken { Header = { Algorithm = SigningAlgorithms.RS256 } };
        var key = new RsaJsonWebKey { KeyId = "published", Algorithm = keyAlgorithm };
        KeysAre(key);
        _clientInfo.IdentityTokenEncryptedResponseAlgorithm = EncryptionAlgorithms.KeyManagement.RsaOaep256;
        _jwtCreator
            .Setup(c => c.IssueAsync(
                token, _signingKeyRS256, key, EncryptionAlgorithms.KeyManagement.RsaOaep256, It.IsAny<string>()))
            .ReturnsAsync(EncodedJwt);
        var formatter = new ClientJwtFormatter(
            _jwtCreator.Object, _clientKeysProvider.Object, _serviceKeysProvider.Object, Options.Create(new OidcOptions()));

        var issuing = formatter.FormatAsync(token, _clientInfo, LogoutTokenPolicy(_clientInfo));

        if (encrypted)
            Assert.Equal(EncodedJwt, await issuing);
        else
            await Assert.ThrowsAsync<ClientJwtRefusedException>(() => issuing);
    }

    /// <summary>
    /// A host's own policy asking for encryption to a client that registered no algorithm.
    /// </summary>
    [Theory]
    [InlineData(EncryptionAlgorithms.KeyManagement.RsaOaep, EncryptionAlgorithms.KeyManagement.RsaOaep)]
    [InlineData(null, EncryptionAlgorithms.KeyManagement.RsaOaep256)]
    public async Task FormatAsync_APolicyRequiringNoRegistration_EncryptsToAPublishedKey(string? declared, string expected)
    {
        const string contentEncryption = EncryptionAlgorithms.ContentEncryption.Aes256Gcm;
        var token = new JsonWebToken { Header = { Algorithm = SigningAlgorithms.RS256 } };
        var key = new RsaJsonWebKey { KeyId = "published", Algorithm = declared };
        KeysAre(key);
        _jwtCreator
            .Setup(c => c.IssueAsync(token, _signingKeyRS256, key, expected, contentEncryption))
            .ReturnsAsync(EncodedJwt);

        var jwt = await _formatter.FormatAsync(
            token, _clientInfo, new ClientJwtEncryption(null, null, contentEncryption, RequireRegisteredAlgorithm: false));

        Assert.Equal(EncodedJwt, jwt);
    }

    private void KeysAre(JsonWebKey clientKey)
    {
        _serviceKeysProvider.Setup(p => p.GetSigningKeys(true)).Returns(new[] { _signingKeyRS256 }.ToAsyncEnumerable());
        _clientKeysProvider.Setup(p => p.GetEncryptionKeys(_clientInfo)).Returns(new[] { clientKey }.ToAsyncEnumerable());
    }
}
