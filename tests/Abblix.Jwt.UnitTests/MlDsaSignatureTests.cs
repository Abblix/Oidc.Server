// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Abblix.Utils;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Abblix.Jwt.UnitTests;

/// <summary>RFC 9964 Appendix A.1, Figures 3 through 5, with the line wrapping removed.</summary>
public class MlDsaSignatureTests
{
    private static (AlgorithmKeyPair Key, string[] Jws) ReadVector(string algorithm)
    {
        using var stream = typeof(MlDsaSignatureTests).Assembly.GetManifestResourceStream(
            "Abblix.Jwt.UnitTests.Rfc9964Vectors.json")!;
        using var document = JsonDocument.Parse(stream);
        var vector = document.RootElement.EnumerateArray().Single(
            entry => entry.GetProperty("jwk").GetProperty("alg").GetString() == algorithm);
        var key = Assert.IsType<AlgorithmKeyPair>(vector.GetProperty("jwk").Deserialize<JsonWebKey>());
        return (key, vector.GetProperty("jws").GetString()!.Split('.'));
    }

    [Theory]
    [InlineData(SigningAlgorithms.MLDsa44)]
    [InlineData(SigningAlgorithms.MLDsa65)]
    [InlineData(SigningAlgorithms.MLDsa87)]
    public void PublicKeySet_RoundTripsWithPublishedThumbprint(string algorithm)
    {
        var (key, _) = ReadVector(algorithm);
        Assert.True(key.HasPrivateKey);
        Assert.Equal(key.KeyId, key.ComputeJwkThumbprintBase64Url());
        var json = JsonSerializer.Serialize(new JsonWebKeySet([key.Sanitize(false)]));
        using var document = JsonDocument.Parse(json);
        Assert.False(document.RootElement.GetProperty("keys")[0].TryGetProperty("priv", out _));
        var read = Assert.IsType<AlgorithmKeyPair>(Assert.Single(JsonSerializer.Deserialize<JsonWebKeySet>(json)!.Keys));
        Assert.False(read.HasPrivateKey);
        Assert.Equal(key.PublicKey, read.PublicKey);
        Assert.Equal(key.KeyId, read.ComputeJwkThumbprintBase64Url());
    }

    [Fact]
    public void Read_RejectsWrongPublicKeyOrSeedSize()
    {
        var (key, _) = ReadVector(SigningAlgorithms.MLDsa44);
        foreach (var malformed in new[] { key with { PublicKey = [1] }, key with { PrivateSeed = [2] },
                     key with { Algorithm = null } })
        {
            var json = JsonSerializer.Serialize<JsonWebKey>(malformed);
            Assert.Throws<JsonException>(() => JsonSerializer.Deserialize<JsonWebKey>(json));
        }
    }

    [Fact]
    public async Task DefaultValidation_RequiresAnExplicitMlDsaPolicy()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton(TimeProvider.System);
        services.AddJsonWebTokens();
        using var provider = services.BuildServiceProvider();
        var algorithms = provider.GetRequiredService<SigningAlgorithmsProvider>().Algorithms.ToArray();
        Assert.Contains(SigningAlgorithms.RS256, algorithms);
        Assert.DoesNotContain(SigningAlgorithms.MLDsa44, algorithms);
        Assert.DoesNotContain(SigningAlgorithms.MLDsa65, algorithms);
        Assert.DoesNotContain(SigningAlgorithms.MLDsa87, algorithms);
        var (key, jws) = ReadVector(SigningAlgorithms.MLDsa44);
        jws[1] = Base64Url.EncodeToString("""{"iss":"https://issuer.example"}"""u8);
        var lookups = 0;
        var result = await provider.GetRequiredService<IJsonWebTokenValidator>().ValidateAsync(
            string.Join('.', jws), new ValidationParameters
            {
                TokenTypes = TokenTypePolicy.CheckedByCaller,
                Options = ValidationOptions.RequireValidSignedTokens,
                ResolveIssuerSigningKeys = _ => { ++lookups; return key.ToAsync<JsonWebKey>(); },
            });
        Assert.Equal(0, lookups);
        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(JwtError.InvalidAlgorithm, error.Error);
        if (!MLDsa.IsSupported)
        {
            Assert.Throws<PlatformNotSupportedException>(() => services.AddMlDsaSignatures());
            Assert.Throws<PlatformNotSupportedException>(() => JsonWebKeyFactory.CreateMlDsa(SigningAlgorithms.MLDsa44));
        }
    }

    [Fact]
    public void KeyFactory_RequiresAnMlDsaParameterSet()
        => Assert.Throws<ArgumentException>(() => JsonWebKeyFactory.CreateMlDsa(SigningAlgorithms.ES256));

    [Theory]
    [InlineData(SigningAlgorithms.MLDsa44)]
    [InlineData(SigningAlgorithms.MLDsa65)]
    [InlineData(SigningAlgorithms.MLDsa87)]
    public async Task PlatformKey_SignsAndVerifiesOnlyUnderExplicitPolicy(string algorithm)
    {
        Assert.SkipUnless(MLDsa.IsSupported, "The operating system does not provide ML-DSA.");
        using var provider = DefaultProvider();
        var creator = provider.GetRequiredService<IJsonWebTokenCreator>();
        var validator = provider.GetRequiredService<IJsonWebTokenValidator>();
        var key = JsonWebKeyFactory.CreateMlDsa(algorithm);
        var publicKey = key.Sanitize(false);
        Assert.Equal(PublicKeyUsages.Signature, key.Usage);
        Assert.Equal(key.ComputeJwkThumbprintBase64Url(), key.KeyId);
        Assert.True(key.HasPrivateKey);
        Assert.False(publicKey.HasPrivateKey);
        Assert.Contains(algorithm, creator.SignedResponseAlgorithmsSupported);
        Assert.DoesNotContain(algorithm, validator.SigningAlgorithmsSupported);
        var token = new JsonWebToken { Payload = { Issuer = "https://issuer.example" } };
        var jwt = await creator.IssueAsync(token, key);
        await Assert.ThrowsAsync<InvalidOperationException>(() => creator.IssueAsync(token, publicKey));
        var selector = provider.GetRequiredService<SigningAlgorithmsProvider>();
        Assert.True(selector.CanSign(key, algorithm));
        var otherKey = JsonWebKeyFactory.CreateMlDsa(algorithm);
        Assert.False(selector.CanSign(key with { PrivateSeed = otherKey.PrivateSeed }, algorithm));
        Assert.False(selector.CanSign(publicKey, algorithm));
        Assert.False(selector.CanSign(key, SigningAlgorithms.RS256));
        var lookups = 0;
        var parameters = new ValidationParameters
        {
            TokenTypes = TokenTypePolicy.CheckedByCaller,
            Options = ValidationOptions.RequireValidSignedTokens,
            AllowedSigningAlgorithms = new HashSet<string> { SigningAlgorithms.RS256 },
            ResolveIssuerSigningKeys = _ => { ++lookups; return publicKey.ToAsync(); },
        };
        var refused = await validator.ValidateAsync(jwt, parameters);
        Assert.True(refused.TryGetFailure(out var error));
        Assert.Equal(JwtError.InvalidAlgorithm, error.Error);
        Assert.Equal(0, lookups);
        var allowed = parameters with { AllowedSigningAlgorithms = new HashSet<string> { algorithm } };
        Assert.True((await validator.ValidateAsync(jwt, allowed)).TryGetSuccess(out _));
        Assert.Equal(1, lookups);
        var parts = jwt.Split('.');
        var signature = Base64Url.DecodeFromChars(parts[2]);
        signature[0] ^= 1;
        parts[2] = Base64Url.EncodeToString(signature);
        Assert.True((await validator.ValidateAsync(string.Join('.', parts), allowed)).TryGetFailure(out var altered));
        Assert.Equal(JwtError.InvalidSignature, altered.Error);
    }

    private static ServiceProvider DefaultProvider()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton(TimeProvider.System);
        services.AddJsonWebTokens();
        return services.BuildServiceProvider();
    }

    [Fact]
    public async Task ServerPolicy_TrustsOnlyIssuerKeysWithinTheAllowedAlgorithms()
    {
        Assert.SkipUnless(MLDsa.IsSupported, "The operating system does not provide ML-DSA.");
        using var provider = DefaultProvider();
        var key = JsonWebKeyFactory.CreateMlDsa(SigningAlgorithms.MLDsa65);
        var publicKey = key.Sanitize(false);
        var token = new JsonWebToken { Payload = { Issuer = "https://issuer.example" } };
        token.Header.SetVerificationKey(publicKey);
        var jwt = await provider.GetRequiredService<IJsonWebTokenCreator>().IssueAsync(token, key);
        var validator = provider.GetRequiredService<IJsonWebTokenValidator>();
        var lookups = 0;
        var own = new ValidationParameters
        {
            TokenTypes = TokenTypePolicy.CheckedByCaller,
            Options = ValidationOptions.RequireValidSignedTokens,
            TrustIssuerMlDsaKeys = true,
            ResolveIssuerSigningKeys = _ => { ++lookups; return publicKey.ToAsync(); },
        };
        foreach (var refused in new[]
                 {
                     own with { TrustIssuerMlDsaKeys = false },
                     own with { AllowedSigningAlgorithms = new HashSet<string> { SigningAlgorithms.RS256 } },
                     own with { ResolveIssuerSigningKeys = null },
                     own with { Options = own.Options | ValidationOptions.UseEmbeddedVerificationKey },
                 })
        {
            Assert.True((await validator.ValidateAsync(jwt, refused)).TryGetFailure(out var error));
            Assert.Equal(JwtError.InvalidAlgorithm, error.Error);
        }
        Assert.Equal(0, lookups);
        Assert.True((await validator.ValidateAsync(jwt, own)).TryGetSuccess(out _));
        Assert.Equal(1, lookups);
    }

    [Fact]
    public async Task RegisteredSigner_SelectsPrivateKeyAfterPublicVerificationKey()
    {
        Assert.SkipUnless(MLDsa.IsSupported, "The operating system does not provide ML-DSA.");
        var services = new ServiceCollection();
        services.AddJsonWebTokens();
        services.AddMlDsaSignatures();
        using var provider = services.BuildServiceProvider();
        var key = JsonWebKeyFactory.CreateMlDsa(SigningAlgorithms.MLDsa44);
        var candidates = new[] { key.Sanitize(false), key }.ToAsyncEnumerable();
        var signing = provider.GetRequiredService<SigningAlgorithmsProvider>();
        Assert.Same(key, await candidates.FirstByAlgorithmAsync(key.Algorithm, null, signing.CanSign));
    }

    [Theory]
    [InlineData(SigningAlgorithms.MLDsa44)]
    [InlineData(SigningAlgorithms.MLDsa65)]
    [InlineData(SigningAlgorithms.MLDsa87)]
    public async Task VerifiesRfcJws_AndRejectsChangedSignatureAndAlgorithm(string algorithm)
    {
        Assert.SkipUnless(MLDsa.IsSupported, "The operating system does not provide ML-DSA.");
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton(TimeProvider.System);
        services.AddJsonWebTokens();
        services.AddMlDsaSignatures();
        using var provider = services.BuildServiceProvider();
        var signer = provider.GetRequiredService<IJsonWebTokenSigner>();
        var (key, jws) = ReadVector(algorithm);
        var header = new JsonWebTokenHeader(JsonNode.Parse(Base64Url.DecodeFromChars(jws[0]))!.AsObject());
        var publicKey = key.Sanitize(false);
        var cancellation = TestContext.Current.CancellationToken;
        var issued = await signer.SignAsync(new JsonWebToken(), key, cancellation);
        Assert.Null(await signer.ValidateAsync(issued.Split('.'), header, publicKey.ToAsync(), cancellation));
        var otherSeed = (byte[])key.PrivateSeed!.Clone();
        otherSeed[0] ^= 1;
        await Assert.ThrowsAsync<CryptographicException>(() =>
            signer.SignAsync(new JsonWebToken(), key with { PrivateSeed = otherSeed }, cancellation));
        Assert.Null(await signer.ValidateAsync(jws, header, publicKey.ToAsync(), cancellation));
        var mismatched = publicKey with { Algorithm = algorithm == SigningAlgorithms.MLDsa44
            ? SigningAlgorithms.MLDsa65 : SigningAlgorithms.MLDsa44 };
        Assert.NotNull(await signer.ValidateAsync(jws, header, mismatched.ToAsync(), cancellation));
        var signature = Base64Url.DecodeFromChars(jws[2]);
        signature[0] ^= 1;
        jws[2] = Base64Url.EncodeToString(signature);
        Assert.NotNull(await signer.ValidateAsync(jws, header, publicKey.ToAsync(), cancellation));
    }
}
