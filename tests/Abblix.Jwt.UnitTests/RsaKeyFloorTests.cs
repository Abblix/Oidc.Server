// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Abblix.Jwt.Encryption;
using Abblix.Jwt.Signing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace Abblix.Jwt.UnitTests;

public class RsaKeyFloorTests
{
    // RFC 7518 states the 2048-bit MUST once per family, never in headings 3 or 4, so a refusal cites the
    // family's section.
    [Theory]
    [InlineData(SigningAlgorithms.RS256, "Section 3.3")]
    [InlineData(SigningAlgorithms.RS384, "Section 3.3")]
    [InlineData(SigningAlgorithms.RS512, "Section 3.3")]
    [InlineData(SigningAlgorithms.PS256, "Section 3.5")]
    [InlineData(SigningAlgorithms.PS384, "Section 3.5")]
    [InlineData(SigningAlgorithms.PS512, "Section 3.5")]
    [InlineData(EncryptionAlgorithms.KeyManagement.Rsa1_5, "Section 4.2")]
    [InlineData(EncryptionAlgorithms.KeyManagement.RsaOaep, "Section 4.3")]
    [InlineData(EncryptionAlgorithms.KeyManagement.RsaOaep256, "Section 4.3")]
    public void RsaSectionFor_NamesTheSectionThatCarriesTheRequirement(string algorithm, string expected)
        => Assert.Equal(expected, KeySizeFloors.RsaSectionFor(algorithm));

    [Fact]
    public void RsaSectionFor_AnAlgorithmWithNoFloor_Refuses()
        => Assert.Throws<ArgumentException>(
            () => KeySizeFloors.RsaSectionFor(SigningAlgorithms.ES256));

    // Called while composing a refusal, so it must not throw over the size message.
    [Theory]
    [InlineData(SigningAlgorithms.RS256, "per RFC 7518 Section 3.3")]
    [InlineData(SigningAlgorithms.PS512, "per RFC 7518 Section 3.5")]
    [InlineData(SigningAlgorithms.None, "for RSA signatures")]
    [InlineData(SigningAlgorithms.ES256, "for RSA signatures")]
    public void RsaSectionForOrNothing_NeverThrows(string algorithm, string expected)
        => Assert.Equal(expected, KeySizeFloors.RsaSectionForOrNothing(algorithm));

    [Fact]
    public void EncryptKey_AKeyBelowTheFloor_IsRefused()
    {
        var encryptor = new RsaKeyEncryptor(EncryptionAlgorithms.KeyManagement.RsaOaep256);

        var error = Assert.Throws<InvalidOperationException>(
            () => encryptor.EncryptKey(HeaderFor(EncryptionAlgorithms.KeyManagement.RsaOaep256),
                PublicOnlyKey(1024), new byte[32]));

        Assert.Contains("1024", error.Message);
        Assert.Contains(KeySizeFloors.MinimumRsaKeyBits.ToString(), error.Message);

        // The half a swapped citation would break: RSA-OAEP-256 is governed by Section 4.3, and an
        // operator who opens Section 4 instead finds nothing that refuses anything.
        Assert.Contains("Section 4.3", error.Message);
    }

    // The control: an encryptor that refused every key would pass the below-the-floor case.
    [Fact]
    public void EncryptKey_AKeyAtTheFloor_Encrypts()
    {
        var encryptor = new RsaKeyEncryptor(EncryptionAlgorithms.KeyManagement.RsaOaep256);

        var encrypted = encryptor.EncryptKey(
            HeaderFor(EncryptionAlgorithms.KeyManagement.RsaOaep256),
            PublicOnlyKey(KeySizeFloors.MinimumRsaKeyBits),
            new byte[32]);

        Assert.Equal(KeySizeFloors.MinimumRsaKeyBits / 8, encrypted.Length);
    }

    // A modulus with no value measures zero, so it fails the floor rather than slipping past.
    [Theory]
    [InlineData(null)]
    [InlineData(new byte[0])]
    [InlineData(new byte[] { 0 })]
    [InlineData(new byte[] { 0, 0, 0, 0, 0, 0, 0, 0 })]
    public void ModulusBitLength_NothingToMeasure_IsZero(byte[]? modulus)
        => Assert.Equal(0, new RsaJsonWebKey { Modulus = modulus }.ModulusBitLength());

    [Theory]
    [InlineData(new byte[] { 0x01 }, 1)]
    [InlineData(new byte[] { 0x80 }, 8)]
    [InlineData(new byte[] { 0xFF }, 8)]
    [InlineData(new byte[] { 0x00, 0x80 }, 8)]
    [InlineData(new byte[] { 0x01, 0x00 }, 9)]
    public void ModulusBitLength_MeasuresFromTheHighestSetBit(byte[] modulus, int expected)
        => Assert.Equal(expected, new RsaJsonWebKey { Modulus = modulus }.ModulusBitLength());

    // Minting is where a configured size becomes a key, so a size the signer would refuse is refused here.
    [Fact]
    public void CreateRsa_BelowTheFloor_Refuses()
    {
        var error = Assert.Throws<ArgumentException>(
            () => JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256, 1024));

        Assert.Contains("1024", error.Message);
        Assert.Contains(KeySizeFloors.MinimumRsaKeyBits.ToString(), error.Message);
    }

    [Fact]
    public void CreateRsa_AtTheFloor_Mints()
    {
        var key = JsonWebKeyFactory.CreateRsa(
            PublicKeyUsages.Signature, SigningAlgorithms.RS256, KeySizeFloors.MinimumRsaKeyBits);

        Assert.Equal(KeySizeFloors.MinimumRsaKeyBits, key.ModulusBitLength());
    }

    private static JsonWebTokenHeader HeaderFor(string algorithm)
        => new(new JsonObject())
        {
            Algorithm = algorithm,
            EncryptionAlgorithm = EncryptionAlgorithms.ContentEncryption.Aes256Gcm,
        };

    // Driven through the real signer: calling the reporter directly would pass a build where nothing calls it.
    [Fact]
    public async Task ValidateAsync_ACandidateKeyBelowTheFloor_IsNamedInTheLog()
    {
        var log = new CapturingLogger();
        var (token, key) = SignedWithAnRsaKeyOf(1024);

        var error = await SignerWith(log).ValidateAsync(
            token.Split('.'), HeaderOf(token), Keys(key), TestContext.Current.CancellationToken);

        Assert.Equal(JwtError.InvalidSignature, Assert.IsType<JwtValidationError>(error).Error);

        var warning = Assert.Single(log.Entries);
        Assert.Equal(LogLevel.Warning, warning.Level);
        Assert.Contains("1024", warning.Message);
        Assert.Contains(KeySizeFloors.MinimumRsaKeyBits.ToString(), warning.Message);
        Assert.Contains(key.KeyId!, warning.Message);
    }

    // The control: an ordinary bad signature must not arrive carrying a key-size explanation.
    [Fact]
    public async Task ValidateAsync_ASignatureThatSimplyDoesNotMatch_SaysNothingAboutSizes()
    {
        var log = new CapturingLogger();
        var (token, _) = SignedWithAnRsaKeyOf(KeySizeFloors.MinimumRsaKeyBits);
        var (_, somebodyElse) = SignedWithAnRsaKeyOf(KeySizeFloors.MinimumRsaKeyBits);

        var error = await SignerWith(log).ValidateAsync(
            token.Split('.'), HeaderOf(token), Keys(somebodyElse), TestContext.Current.CancellationToken);

        Assert.Equal(JwtError.InvalidSignature, Assert.IsType<JwtValidationError>(error).Error);
        Assert.Empty(log.Entries);
    }

    private static JsonWebTokenHeader HeaderOf(string token)
        => new(JsonNode.Parse(Base64Url.DecodeFromChars(token.Split('.')[0]))!.AsObject());

    // Signed with RSA directly: the library's signer refuses an undersized key, and this token predates that.
    private static (string Token, RsaJsonWebKey Key) SignedWithAnRsaKeyOf(int bits)
    {
        using var rsa = RSA.Create(bits);
        var parameters = rsa.ExportParameters(false);
        var key = new RsaJsonWebKey
        {
            KeyId = $"retired-{bits}",
            Usage = PublicKeyUsages.Signature,
            Algorithm = SigningAlgorithms.RS256,
            Modulus = parameters.Modulus,
            Exponent = parameters.Exponent,
        };

        var header = Base64Url.EncodeToString(Encoding.UTF8.GetBytes(
            $$"""{"alg":"RS256","typ":"JWT","kid":"{{key.KeyId}}"}"""));
        var payload = Base64Url.EncodeToString(Encoding.UTF8.GetBytes("""{"sub":"someone"}"""));
        var signature = rsa.SignData(
            Encoding.UTF8.GetBytes($"{header}.{payload}"), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

        return ($"{header}.{payload}.{Base64Url.EncodeToString(signature)}", key);
    }

    private static async IAsyncEnumerable<JsonWebKey> Keys(params JsonWebKey[] keys)
    {
        foreach (var key in keys)
        {
            yield return key;
        }

        await Task.CompletedTask;
    }

    private static JsonWebTokenSigner SignerWith(CapturingLogger log)
    {
        var services = new ServiceCollection();
        services.AddKeyedSingleton<ISignatureAlgorithm<RsaJsonWebKey>>(
            SigningAlgorithms.RS256, (_, _) => new RsaSigner(SigningAlgorithms.RS256));

        return new JsonWebTokenSigner(
            new JwsTokenSigner(NoSigning.Instance),
            new JwsSignatureVerifier(
                log,
                new KeyedSignatureCheck(NullLogger<KeyedSignatureCheck>.Instance, services.BuildServiceProvider())));
    }

    // The verify path never reaches signing.
    private sealed class NoSigning : IDataSigner
    {
        public static readonly NoSigning Instance = new();

        public bool CanSign(JsonWebKey key) => false;

        public Task<byte[]> SignAsync(
            JsonWebKey key, string algorithm, byte[] data, CancellationToken cancellationToken)
            => throw new NotSupportedException("The verify path does not sign.");
    }

    private sealed class CapturingLogger : ILogger<JwsSignatureVerifier>
    {
        private readonly List<(LogLevel Level, string Message)> _entries = [];

        public IReadOnlyList<(LogLevel Level, string Message)> Entries => _entries;

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter)
            => _entries.Add((logLevel, formatter(state, exception)));
    }


    // An alg-less RSA key stays a candidate for ES256 or HS256, where a size report would pass an
    // algorithm-confusion probe off as a retired key.
    [Theory]
    [InlineData(SigningAlgorithms.ES256)]
    [InlineData(SigningAlgorithms.HS256)]
    public async Task ValidateAsync_AnAlgorithmWithNoRsaFloor_SaysNothingAboutSizes(string algorithm)
    {
        var log = new CapturingLogger();
        var (token, key) = SignedWithAnRsaKeyOf(1024);
        key.Algorithm = null;

        var header = new JsonWebTokenHeader(new JsonObject
        {
            { "alg", algorithm },
            { "typ", "JWT" },
        });

        await SignerWith(log).ValidateAsync(
            token.Split('.'), header, Keys(key), TestContext.Current.CancellationToken);

        Assert.Empty(log.Entries);
    }

    [Fact]
    public async Task ValidateAsync_AnUndersizedHmacSecret_IsNamedInTheLog()
    {
        var log = new CapturingLogger();
        var key = new OctetJsonWebKey
        {
            KeyId = "shared-short",
            Usage = PublicKeyUsages.Signature,
            Algorithm = SigningAlgorithms.HS256,
            KeyValue = new byte[16],
        };

        var header = new JsonWebTokenHeader(new JsonObject
        {
            { "alg", SigningAlgorithms.HS256 },
            { "kid", key.KeyId },
        });

        await SignerWith(log).ValidateAsync(
            ["e30", "e30", "AAAA"], header, Keys(key), TestContext.Current.CancellationToken);

        var warning = Assert.Single(log.Entries);
        Assert.Contains("128", warning.Message, StringComparison.Ordinal);
        Assert.Contains("256", warning.Message, StringComparison.Ordinal);
    }

    // Held as agreement between the report and the citation, since listing the algorithms would be a third copy.
    [Theory]
    [InlineData(SigningAlgorithms.RS256)]
    [InlineData(SigningAlgorithms.RS384)]
    [InlineData(SigningAlgorithms.RS512)]
    [InlineData(SigningAlgorithms.PS256)]
    [InlineData(SigningAlgorithms.PS384)]
    [InlineData(SigningAlgorithms.PS512)]
    [InlineData(EncryptionAlgorithms.KeyManagement.Rsa1_5)]
    [InlineData(EncryptionAlgorithms.KeyManagement.RsaOaep)]
    [InlineData(EncryptionAlgorithms.KeyManagement.RsaOaep256)]
    [InlineData(SigningAlgorithms.ES256)]
    [InlineData(SigningAlgorithms.HS256)]
    [InlineData(SigningAlgorithms.None)]
    public void MinimumRsaKeyBitsFor_AgreesWithTheSectionTheRefusalCites(string algorithm)
    {
        var hasSection = KeySizeFloors.RsaSectionForOrNothing(algorithm).StartsWith(
            "per RFC 7518", StringComparison.Ordinal);

        Assert.Equal(hasSection, KeySizeFloors.MinimumRsaKeyBitsFor(algorithm).HasValue);
    }

    private static RsaJsonWebKey PublicOnlyKey(int bits)
    {
        using var rsa = RSA.Create(bits);
        var parameters = rsa.ExportParameters(false);

        return new RsaJsonWebKey
        {
            KeyId = "floor-test",
            Usage = PublicKeyUsages.Encryption,
            Modulus = parameters.Modulus,
            Exponent = parameters.Exponent,
        };
    }
}
