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
using Abblix.Jwt.Encryption;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Tokens.Formatters;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Abblix.Utils;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;
using Moq;
using Xunit;
using static Abblix.Jwt.EncryptionAlgorithms;

namespace Abblix.Oidc.Server.UnitTests.Features.Tokens.Formatters;

public class ClientEncryptionKeyResolverTests
{
    private const string ClientSecret = "GfSpzT3oVvYx8qWk2LmN7bR4cJ9dH6eA";

    private const string HostRsaAlgorithm = "X-HOST-RSA";

    private static readonly DateTimeOffset Now = new(2026, 11, 15, 12, 0, 0, TimeSpan.Zero);

    private static readonly SecurityProfileRequirements NoProfile = SecurityProfileRequirements.Resolve(ClientSecurityProfile.None);

    private readonly Mock<IClientKeysProvider> _clientKeys = new(MockBehavior.Strict);

    private static readonly EncryptionAlgorithmsProvider Algorithms = TestEncryptionAlgorithms.With(services => services
        .AddRsaPkcs1KeyManagement()
        .AddPbes2KeyManagement()
        .AddKeyedSingleton<IKeyManagementAlgorithm<RsaJsonWebKey>>(
            HostRsaAlgorithm,
            (serviceProvider, _) => serviceProvider.GetRequiredKeyedService<IKeyManagementAlgorithm<RsaJsonWebKey>>(
                KeyManagement.RsaOaep256)));

    private ClientEncryptionKeyResolver Resolver(
        IJsonWebTokenCreator? creator = null, IClientSecretEncryptor? encryptor = null)
        => new(
            new ProfiledJwtIssuer(creator ?? EveryAlgorithm(), Algorithms),
            _clientKeys.Object,
            new FakeTimeProvider(Now),
            Algorithms,
            encryptor ?? Mock.Of<IClientSecretEncryptor>());

    private static IJsonWebTokenCreator EveryAlgorithm()
    {
        var creator = new Mock<IJsonWebTokenCreator>(MockBehavior.Strict);
        creator.Setup(c => c.EncryptedResponseAlgorithmsSupported).Returns(
        [
            KeyManagement.RsaOaep256, KeyManagement.Aes128KW, KeyManagement.Aes192KW, KeyManagement.Aes256KW,
            KeyManagement.Aes128Gcmkw, KeyManagement.Dir, KeyManagement.Pbes2HmacSha256Aes128KW,
        ]);
        return creator.Object;
    }

    private static ClientInfo ClientHolding(params ClientSecret[] secrets) => new(TestConstants.DefaultClientId)
    {
        TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretJwt,
        ClientSecrets = secrets,
    };

    // OpenID Connect Core 1.0 section 10.2 key derivation; the expected digests are computed outside the library.
    [Theory]
    [InlineData(KeyManagement.Aes128KW, ContentEncryption.Aes256CbcHmacSha512, "EE295520A9FF3D46618AF0828E11935E")]
    [InlineData(KeyManagement.Aes128Gcmkw, ContentEncryption.Aes128CbcHmacSha256, "EE295520A9FF3D46618AF0828E11935E")]
    [InlineData(KeyManagement.Aes192KW, ContentEncryption.Aes128CbcHmacSha256,
        "EE295520A9FF3D46618AF0828E11935EF581020690836B6A")]
    [InlineData(KeyManagement.Dir, ContentEncryption.Aes128Gcm, "EE295520A9FF3D46618AF0828E11935E")]
    [InlineData(KeyManagement.Dir, ContentEncryption.Aes128CbcHmacSha256,
        "EE295520A9FF3D46618AF0828E11935EF581020690836B6A1F5CA2BFFEDFE95A")]
    [InlineData(KeyManagement.Dir, ContentEncryption.Aes192CbcHmacSha384,
        "EB773F24429662386DCD35CFB72FA7548BBF6530AF952D29BFB5728C22713D89A7624937D4C48F57A0B82EDDF35F53EF")]
    [InlineData(KeyManagement.Dir, ContentEncryption.Aes256CbcHmacSha512,
        "019AA45FBBB44B5C152DB85E0DB7B2C778F8F31CB0622B8AD3B181407C1AD440A9B54BAB223E250C403F0A8565E0EA6CA297D2B0B05E008FE4224512ECDEAD73")]
    public async Task ASymmetricAlgorithm_EncryptsToTheKeyDerivedFromTheSecret(
        string algorithm, string contentEncryption, string expectedKeyHex)
    {
        var key = await Resolver().ResolveAsync(SingleIssuer.Tenant,
            NoProfile, ClientHolding(new ClientSecret { Value = ClientSecret }), algorithm, contentEncryption);

        var derived = Assert.IsType<OctetJsonWebKey>(key);
        Assert.Equal(Convert.FromHexString(expectedKeyHex), derived.KeyValue);
        Assert.Equal(algorithm, derived.Algorithm);
    }

    [Fact]
    public async Task ARegisteredClientsKeyIsDerivedFromItsDecryptedSecret()
    {
        byte[] encrypted = [1, 2, 3];
        var encryptor = new Mock<IClientSecretEncryptor>();
        encryptor
            .Setup(e => e.Decrypt(TestTenant.Matched, TestConstants.DefaultClientId, encrypted))
            .Returns(ClientSecret);

        var registered = await Resolver(encryptor: encryptor.Object).ResolveAsync(
            SingleIssuer.Tenant, NoProfile, ClientHolding(new ClientSecret { EncryptedValue = encrypted }),
            KeyManagement.Aes128KW, ContentEncryption.Aes128CbcHmacSha256);
        var declared = await Resolver().ResolveAsync(
            SingleIssuer.Tenant, NoProfile, ClientHolding(new ClientSecret { Value = ClientSecret }),
            KeyManagement.Aes128KW, ContentEncryption.Aes128CbcHmacSha256);

        Assert.Equal(
            Assert.IsType<OctetJsonWebKey>(declared).KeyValue,
            Assert.IsType<OctetJsonWebKey>(registered).KeyValue);
    }

    [Theory]
    [InlineData(KeyManagement.Aes128KW, ContentEncryption.Aes128CbcHmacSha256, "EE295520A9FF3D46618AF0828E11935E")]
    [InlineData(KeyManagement.Dir, ContentEncryption.Aes128CbcHmacSha256,
        "EE295520A9FF3D46618AF0828E11935EF581020690836B6A1F5CA2BFFEDFE95A")]
    public async Task AJwtEncryptedToTheDerivedKey_OpensWithTheClientsOwnKey(
        string algorithm, string contentEncryption, string clientKeyHex)
    {
        var services = new ServiceCollection();
        services.AddSingleton(TimeProvider.System);
        services.AddLogging();
        services.AddJsonWebTokens();
        await using var provider = services.BuildServiceProvider();
        var creator = provider.GetRequiredService<IJsonWebTokenCreator>();

        var key = await Resolver(creator).ResolveAsync(SingleIssuer.Tenant,
            NoProfile, ClientHolding(new ClientSecret { Value = ClientSecret }), algorithm, contentEncryption);

        var signingKey = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature);
        var token = new JsonWebToken
        {
            Header = { Algorithm = SigningAlgorithms.RS256 },
            Payload = { JwtId = "jti", Issuer = "https://op.example.com", Audiences = [TestConstants.DefaultClientId] },
        };
        var jwe = await creator.IssueAsync(token, signingKey, Assert.IsType<OctetJsonWebKey>(key), algorithm, contentEncryption);

        var clientKey = new OctetJsonWebKey { KeyValue = Convert.FromHexString(clientKeyHex) };
        var opened = await provider.GetRequiredService<IJsonWebTokenValidator>().ValidateAsync(jwe, new ValidationParameters
        {
            TokenTypes = TokenTypePolicy.CheckedByCaller,
            ValidateAudience = _ => Task.FromResult(true),
            ValidateIssuer = _ => Task.FromResult(true),
            ResolveTokenDecryptionKeys = _ => clientKey.ToAsync(),
            ResolveIssuerSigningKeys = _ => signingKey.ToAsync(),
        });

        Assert.True(opened.TryGetSuccess(out var decrypted));
        Assert.Equal("jti", decrypted.Payload.JwtId);
    }

    // Section 10.2 derives a symmetric key from the client secret only, and forbids it to public clients.
    [Theory]
    [InlineData("hash only")]
    [InlineData("expired")]
    [InlineData("public")]
    public async Task ASymmetricAlgorithm_WithoutASecretTheServerReads_HasNoKey(string client)
    {
        var expired = Now.AddMinutes(-1);
        var clientInfo = client switch
        {
            "hash only" => ClientHolding(new ClientSecret { Sha512Hash = [1] }),
            "expired" => ClientHolding(new ClientSecret { Value = ClientSecret, ExpiresAt = expired }),
            "public" => ClientHolding(new ClientSecret { Value = ClientSecret }) with
            {
                TokenEndpointAuthMethod = ClientAuthenticationMethods.None,
            },
            _ => throw new ArgumentOutOfRangeException(nameof(client), client, null),
        };

        var key = await Resolver().ResolveAsync(SingleIssuer.Tenant,
            NoProfile, clientInfo, KeyManagement.Aes128KW, ContentEncryption.Aes128CbcHmacSha256);

        Assert.Null(key);
        _clientKeys.Verify(k => k.GetEncryptionKeys(It.IsAny<ClientInfo>()), Times.Never);
    }

    [Fact]
    public async Task AnExpiredSecret_IsPassedOverForTheNext()
    {
        var clientInfo = ClientHolding(
            new ClientSecret { Value = "an-expired-secret", ExpiresAt = Now.AddMinutes(-1) },
            new ClientSecret { Value = ClientSecret });

        var key = await Resolver().ResolveAsync(SingleIssuer.Tenant,
            NoProfile, clientInfo, KeyManagement.Aes128KW, ContentEncryption.Aes128CbcHmacSha256);

        Assert.Equal(
            Convert.FromHexString("EE295520A9FF3D46618AF0828E11935E"), Assert.IsType<OctetJsonWebKey>(key).KeyValue);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task OfSeveralSecrets_TheOneExpiringLastIsUsed(bool newerNeverExpires)
    {
        var clientInfo = ClientHolding(
            new ClientSecret { Value = "the-older-secret", ExpiresAt = Now.AddDays(1) },
            new ClientSecret { Value = ClientSecret, ExpiresAt = newerNeverExpires ? null : Now.AddDays(30) });

        var key = await Resolver().ResolveAsync(SingleIssuer.Tenant,
            NoProfile, clientInfo, KeyManagement.Aes128KW, ContentEncryption.Aes128CbcHmacSha256);

        Assert.Equal(
            Convert.FromHexString("EE295520A9FF3D46618AF0828E11935E"), Assert.IsType<OctetJsonWebKey>(key).KeyValue);
    }

    // Section 10.2 derives a key for AES key wrapping and direct encryption alone.
    [Theory]
    [InlineData(KeyManagement.Pbes2HmacSha256Aes128KW, ContentEncryption.Aes128CbcHmacSha256)]
    [InlineData(KeyManagement.Dir, "A512-HOST")]
    public async Task ASymmetricAlgorithmSection10_2DerivesNoKeyFor_HasNone(string algorithm, string contentEncryption)
    {
        var key = await Resolver().ResolveAsync(SingleIssuer.Tenant,
            NoProfile, ClientHolding(new ClientSecret { Value = ClientSecret }), algorithm, contentEncryption);

        Assert.Null(key);
    }

    [Fact]
    public async Task AnAsymmetricAlgorithm_EncryptsToAPublishedKeyOnly()
    {
        var published = new RsaJsonWebKey { KeyId = "rsa", Usage = PublicKeyUsages.Encryption };
        var clientInfo = ClientHolding(new ClientSecret { Value = ClientSecret });
        _clientKeys
            .Setup(k => k.GetEncryptionKeys(clientInfo))
            .Returns(new JsonWebKey[] { new OctetJsonWebKey { KeyValue = new byte[32] }, published }.ToAsyncEnumerable());

        var key = await Resolver().ResolveAsync(SingleIssuer.Tenant,
            NoProfile, clientInfo, KeyManagement.RsaOaep256, ContentEncryption.Aes128CbcHmacSha256);

        Assert.Same(published, key);
    }

    [Fact]
    public async Task AHostsAlgorithm_EncryptsToAPublishedKeyDeclaringIt()
    {
        var published = new RsaJsonWebKey
        {
            KeyId = "rsa", Usage = PublicKeyUsages.Encryption, Algorithm = HostRsaAlgorithm,
        };
        var clientInfo = ClientHolding(new ClientSecret { Value = ClientSecret });
        _clientKeys
            .Setup(k => k.GetEncryptionKeys(clientInfo))
            .Returns(new JsonWebKey[] { published }.ToAsyncEnumerable());
        var creator = new Mock<IJsonWebTokenCreator>(MockBehavior.Strict);
        creator.Setup(c => c.EncryptedResponseAlgorithmsSupported).Returns([HostRsaAlgorithm]);

        var key = await Resolver(creator.Object).ResolveAsync(SingleIssuer.Tenant,
            NoProfile, clientInfo, HostRsaAlgorithm, ContentEncryption.Aes128CbcHmacSha256);

        Assert.Same(published, key);
    }

    // OpenID Connect Dynamic Client Registration 1.0 section 2: a JWK Set "MUST NOT contain private or
    // symmetric key values".
    [Fact]
    public async Task ASymmetricAlgorithm_IsNotServedByAPublishedOctetKey()
    {
        var clientInfo = ClientHolding();
        _clientKeys
            .Setup(k => k.GetEncryptionKeys(clientInfo))
            .Returns(new JsonWebKey[]
            {
                new OctetJsonWebKey { Algorithm = KeyManagement.Aes128KW, KeyValue = new byte[16] },
            }.ToAsyncEnumerable());

        var key = await Resolver().ResolveAsync(SingleIssuer.Tenant,
            NoProfile, clientInfo, KeyManagement.Aes128KW, ContentEncryption.Aes128CbcHmacSha256);

        Assert.Null(key);
    }

    [Fact]
    public async Task ASymmetricAlgorithmTheHostDoesNotPerform_HasNoKey()
    {
        var creator = new Mock<IJsonWebTokenCreator>(MockBehavior.Strict);
        creator.Setup(c => c.EncryptedResponseAlgorithmsSupported).Returns([KeyManagement.RsaOaep256]);

        var key = await Resolver(creator.Object).ResolveAsync(SingleIssuer.Tenant,
            NoProfile,
            ClientHolding(new ClientSecret { Value = ClientSecret }),
            KeyManagement.Aes128KW,
            ContentEncryption.Aes128CbcHmacSha256);

        Assert.Null(key);
    }
}
