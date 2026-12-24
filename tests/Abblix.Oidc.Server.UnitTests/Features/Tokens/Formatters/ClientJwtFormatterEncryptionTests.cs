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
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Tokens.Formatters;
using Microsoft.Extensions.Options;
using Moq;
using Xunit;
using static Abblix.Jwt.EncryptionAlgorithms;

namespace Abblix.Oidc.Server.UnitTests.Features.Tokens.Formatters;

/// <summary>
/// Which key <see cref="ClientJwtFormatter"/> encrypts a client's JWT to, and under which algorithm.
/// </summary>
public class ClientJwtFormatterEncryptionTests
{
    private const string Secret = "client-secret";
    private const string CustomAlgorithm = "X-CUSTOM";
    private const string Jwt = "jwt";
    private const string EncryptedClaims = "encrypted claims";

    private static readonly DateTimeOffset Now = new(2026, 6, 2, 12, 0, 0, TimeSpan.Zero);

    private readonly Mock<IJsonWebTokenCreator> _creator = new(MockBehavior.Strict);
    private readonly Mock<IClientKeysProvider> _clientKeys = new(MockBehavior.Strict);
    private readonly Mock<IJsonWebTokenEncryptor> _encryptor = new(MockBehavior.Strict);
    private readonly ClientInfo _client = new("client");
    private readonly JsonWebKey _signingKey = new RsaJsonWebKey { Algorithm = SigningAlgorithms.RS256 };

    private JsonWebKey? _usedKey;
    private string? _usedAlgorithm;
    private byte[]? _plaintext;

    public ClientJwtFormatterEncryptionTests()
    {
        _creator
            .Setup(c => c.IssueAsync(
                It.IsAny<JsonWebToken>(), It.IsAny<JsonWebKey?>(), It.IsAny<JsonWebKey?>(),
                It.IsAny<string>(), It.IsAny<string>()))
            .Callback<JsonWebToken, JsonWebKey?, JsonWebKey?, string, string>(
                (_, _, key, algorithm, _) => (_usedKey, _usedAlgorithm) = (key, algorithm))
            .ReturnsAsync(Jwt);
        _encryptor
            .Setup(e => e.EncryptAsync(
                It.IsAny<byte[]>(), It.IsAny<JsonWebKey>(), It.IsAny<string?>(),
                It.IsAny<string>(), It.IsAny<string>(), It.IsAny<CancellationToken>()))
            .Callback<byte[], JsonWebKey, string?, string, string, CancellationToken>(
                (plaintext, key, _, algorithm, _, _) =>
                    (_plaintext, _usedKey, _usedAlgorithm) = (plaintext, key, algorithm))
            .ReturnsAsync(EncryptedClaims);
    }

    /// <summary>
    /// The policies of every response, none of which asks for encryption unless its algorithm is registered.
    /// </summary>
    [Fact]
    public async Task NoRegisteredAlgorithm_LeavesTheClientKeysAlone()
    {
        var options = new OidcOptions();

        foreach (var policy in new[]
                 {
                     ClientJwtEncryption.ForIdentityToken(_client, options),
                     ClientJwtEncryption.ForUserInfo(_client, options),
                     ClientJwtEncryption.ForIntrospection(_client, options),
                     ClientJwtEncryption.ForJarm(_client, options),
                 })
        {
            Assert.Equal(Jwt, await FormatAsync(policy));
            Assert.Null(_usedKey);
        }
    }

    [Theory]
    [InlineData(KeyManagement.Rsa1_5, JsonWebKeyTypes.Rsa)]
    [InlineData(KeyManagement.RsaOaep, JsonWebKeyTypes.Rsa)]
    [InlineData(KeyManagement.RsaOaep256, JsonWebKeyTypes.Rsa)]
    [InlineData(KeyManagement.EcdhEs, JsonWebKeyTypes.EllipticCurve)]
    [InlineData(KeyManagement.EcdhEsAes128KW, JsonWebKeyTypes.EllipticCurve)]
    [InlineData(KeyManagement.EcdhEsAes192KW, JsonWebKeyTypes.EllipticCurve)]
    [InlineData(KeyManagement.EcdhEsAes256KW, JsonWebKeyTypes.EllipticCurve)]
    [InlineData(KeyManagement.Aes256KW, JsonWebKeyTypes.Octet)]
    [InlineData(KeyManagement.Pbes2HmacSha256Aes128KW, JsonWebKeyTypes.Octet)]
    [InlineData(KeyManagement.Pbes2HmacSha384Aes192KW, JsonWebKeyTypes.Octet)]
    [InlineData(KeyManagement.Pbes2HmacSha512Aes256KW, JsonWebKeyTypes.Octet)]
    public async Task RegisteredAlgorithm_TakesTheFirstPublishedKeyOfItsType(string algorithm, string keyType)
    {
        Publish(
            new RsaJsonWebKey { KeyId = "for another algorithm", Algorithm = SigningAlgorithms.RS256 },
            new OctetJsonWebKey { KeyId = "without a value" },
            new OctetJsonWebKey { KeyId = "empty", KeyValue = [] },
            new RsaJsonWebKey(),
            new EllipticCurveJsonWebKey(),
            new OctetJsonWebKey { KeyValue = new byte[32] });

        await FormatAsync(Registered(algorithm));

        Assert.Equal(algorithm, _usedAlgorithm);
        Assert.Equal(keyType, _usedKey!.KeyType);
        Assert.Null(_usedKey.KeyId);
    }

    /// <summary>
    /// A key management algorithm the host registered beside the standard ones, whose keys the server cannot judge.
    /// </summary>
    [Theory]
    [InlineData(CustomAlgorithm)]
    [InlineData(null)]
    public async Task AlgorithmTheHostAdded_TakesAKeyThatDeclaresItOrNone(string? declared)
    {
        var expected = new RsaJsonWebKey { Algorithm = declared };
        Publish(new RsaJsonWebKey { Algorithm = KeyManagement.RsaOaep }, expected);

        await FormatAsync(Registered(CustomAlgorithm));

        Assert.Same(expected, _usedKey);
        Assert.Equal(CustomAlgorithm, _usedAlgorithm);
    }

    /// <summary>
    /// OpenID Connect Core 1.0 section 10.2: the left truncated bits of the hash of the client secret, SHA-256 up to
    /// 256 bits, SHA-384 up to 384 and SHA-512 up to 512.
    /// </summary>
    [Theory]
    [InlineData(KeyManagement.Aes128KW, ContentEncryption.Aes256CbcHmacSha512, nameof(SHA256), 16)]
    [InlineData(KeyManagement.Aes192KW, ContentEncryption.Aes256CbcHmacSha512, nameof(SHA256), 24)]
    [InlineData(KeyManagement.Aes256KW, ContentEncryption.Aes256CbcHmacSha512, nameof(SHA256), 32)]
    [InlineData(KeyManagement.Aes128Gcmkw, ContentEncryption.Aes256CbcHmacSha512, nameof(SHA256), 16)]
    [InlineData(KeyManagement.Aes192Gcmkw, ContentEncryption.Aes256CbcHmacSha512, nameof(SHA256), 24)]
    [InlineData(KeyManagement.Aes256Gcmkw, ContentEncryption.Aes256CbcHmacSha512, nameof(SHA256), 32)]
    [InlineData(KeyManagement.Dir, ContentEncryption.Aes128Gcm, nameof(SHA256), 16)]
    [InlineData(KeyManagement.Dir, ContentEncryption.Aes192Gcm, nameof(SHA256), 24)]
    [InlineData(KeyManagement.Dir, ContentEncryption.Aes256Gcm, nameof(SHA256), 32)]
    [InlineData(KeyManagement.Dir, ContentEncryption.Aes128CbcHmacSha256, nameof(SHA256), 32)]
    [InlineData(KeyManagement.Dir, ContentEncryption.Aes192CbcHmacSha384, nameof(SHA384), 48)]
    [InlineData(KeyManagement.Dir, ContentEncryption.Aes256CbcHmacSha512, nameof(SHA512), 64)]
    public async Task SymmetricAlgorithm_DerivesTheKeyFromTheClientSecret(
        string algorithm, string contentEncryption, string hash, int size)
    {
        // Published, and of no length this algorithm takes
        Publish(new OctetJsonWebKey { KeyValue = new byte[7] });
        _client.ClientSecrets = [new ClientSecret { Value = Secret }];

        await FormatAsync(Registered(algorithm, contentEncryption));

        var octets = Encoding.UTF8.GetBytes(Secret);
        var digest = hash switch
        {
            nameof(SHA256) => SHA256.HashData(octets),
            nameof(SHA384) => SHA384.HashData(octets),
            _ => SHA512.HashData(octets),
        };
        Assert.Equal(digest[..size], Assert.IsType<OctetJsonWebKey>(_usedKey).KeyValue);
        Assert.Equal(algorithm, _usedAlgorithm);
    }

    [Fact]
    public async Task DerivedKey_ComesFromTheSecretExpiringLast()
    {
        Publish();
        _client.ClientSecrets =
        [
            new ClientSecret { Value = "expires later", ExpiresAt = Now.AddDays(2) },
            new ClientSecret { Value = "never expires" },
            new ClientSecret { Value = "expires soon", ExpiresAt = Now.AddDays(1) },
        ];

        await FormatAsync(Registered(KeyManagement.Aes256KW));

        Assert.Equal(
            SHA256.HashData("never expires"u8), Assert.IsType<OctetJsonWebKey>(_usedKey).KeyValue);
    }

    public static TheoryData<string, string?, string, bool, bool> ClientsWithoutAKey => new()
    {
        { KeyManagement.Aes256KW, Secret, ClientAuthenticationMethods.None, false, true },
        { KeyManagement.Aes256KW, Secret, ClientAuthenticationMethods.ClientSecretJwt, true, true },
        { KeyManagement.Aes256KW, null, ClientAuthenticationMethods.ClientSecretBasic, false, true },
        { KeyManagement.Aes256KW, null, ClientAuthenticationMethods.PrivateKeyJwt, false, false },
        { KeyManagement.Pbes2HmacSha256Aes128KW, Secret, ClientAuthenticationMethods.ClientSecretJwt, false, true },
        { KeyManagement.RsaOaep, Secret, ClientAuthenticationMethods.ClientSecretJwt, false, true },
    };

    [Theory]
    [MemberData(nameof(ClientsWithoutAKey))]
    public async Task ClientWithNoKeyForItsAlgorithm_IsRefused(
        string algorithm, string? secret, string authenticationMethod, bool expired, bool secrets)
    {
        Publish();
        _client.TokenEndpointAuthMethod = authenticationMethod;
        var clientSecret = new ClientSecret
        {
            Value = secret,
            Sha256Hash = SHA256.HashData(Encoding.UTF8.GetBytes(Secret)),
            ExpiresAt = expired ? Now.AddSeconds(-1) : null,
        };
        _client.ClientSecrets = secrets ? [clientSecret] : null;

        var refusal = await Assert.ThrowsAsync<ClientEncryptionKeyNotFoundException>(
            () => FormatAsync(Registered(algorithm)));

        Assert.Equal((_client.ClientId, algorithm), (refusal.ClientId, refusal.KeyManagementAlgorithm));
        _creator.VerifyNoOtherCalls();
    }

    /// <summary>
    /// A host's own policy asking for encryption to a client that registered no algorithm.
    /// </summary>
    [Theory]
    [InlineData(KeyManagement.RsaOaep, KeyManagement.RsaOaep)]
    [InlineData(null, KeyManagement.RsaOaep256)]
    public async Task PolicyRequiringNoRegistration_EncryptsToAPublishedKey(string? declared, string expected)
    {
        var key = new RsaJsonWebKey { Algorithm = declared };
        Publish(key);

        await FormatAsync(new ClientJwtEncryption(
            null, null, ContentEncryption.Aes256Gcm, RequireRegisteredAlgorithm: false));

        Assert.Same(key, _usedKey);
        Assert.Equal(expected, _usedAlgorithm);
    }

    [Fact]
    public async Task UnsignedUserInfo_IsEncryptedAsItsClaimsSet()
    {
        _client.UserInfoEncryptedResponseAlgorithm = KeyManagement.RsaOaep;
        var key = new RsaJsonWebKey();
        Publish(key);

        var jwt = await FormatAsync(
            ClientJwtEncryption.ForUserInfo(_client, new OidcOptions()), SigningAlgorithms.None);

        Assert.Equal(EncryptedClaims, jwt);
        Assert.Same(key, _usedKey);
        Assert.Equal(KeyManagement.RsaOaep, _usedAlgorithm);
        Assert.Equal("user", JsonNode.Parse(_plaintext)![IanaClaimTypes.Sub]!.GetValue<string>());
    }

    /// <summary>
    /// Only an unsigned JWT whose policy says so is its bare claims set, and only where the encryptor is given.
    /// </summary>
    [Theory]
    [InlineData(SigningAlgorithms.RS256, true, true)]
    [InlineData(SigningAlgorithms.None, false, true)]
    [InlineData(SigningAlgorithms.None, true, false)]
    public async Task AnyOtherEncryptedJwt_KeepsTheJwtInside(string signing, bool unsignedIsClaimsSet, bool encryptor)
    {
        Publish(new RsaJsonWebKey());
        var policy = Registered(KeyManagement.RsaOaep) with { UnsignedIsClaimsSet = unsignedIsClaimsSet };

        Assert.Equal(Jwt, await FormatAsync(policy, signing, encryptor));
        Assert.NotNull(_usedKey);
    }

    private static ClientJwtEncryption Registered(
        string algorithm, string contentEncryption = ContentEncryption.Aes256CbcHmacSha512)
        => new(algorithm, contentEncryption, ContentEncryption.Aes256CbcHmacSha512, RequireRegisteredAlgorithm: true);

    private void Publish(params JsonWebKey[] keys)
        => _clientKeys.Setup(p => p.GetEncryptionKeys(_client)).Returns(keys.ToAsyncEnumerable());

    private Task<string> FormatAsync(
        ClientJwtEncryption policy, string signingAlgorithm = SigningAlgorithms.RS256, bool encryptor = true)
    {
        var serviceKeys = new Mock<IAuthServiceKeysProvider>(MockBehavior.Strict);
        serviceKeys.Setup(p => p.GetSigningKeys(true)).Returns(new[] { _signingKey }.ToAsyncEnumerable());
        var clock = new Mock<TimeProvider>(MockBehavior.Strict);
        clock.Setup(c => c.GetUtcNow()).Returns(Now);

        var formatter = new ClientJwtFormatter(
            _creator.Object,
            _clientKeys.Object,
            serviceKeys.Object,
            Options.Create(new OidcOptions()),
            encryptor ? _encryptor.Object : null,
            clock.Object);

        return formatter.FormatAsync(
            new JsonWebToken { Header = { Algorithm = signingAlgorithm }, Payload = { Subject = "user" } },
            _client,
            policy);
    }
}
