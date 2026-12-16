// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using Abblix.Jwt.ExternalKeys;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Abblix.Jwt.UnitTests;

public class ExternalSignerTests
{
    private const string Issuer = "https://auth.example.com";

    [Fact]
    public async Task PublicOnlySigningKey_SignsViaExternalSigner_AndValidatesWithPublicKey()
    {
        var fullKey = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256);
        var publicOnlyKey = (RsaJsonWebKey)fullKey.Sanitize(includePrivateKeys: false);
        Assert.False(publicOnlyKey.HasPrivateKey);

        var custodian = new FakeCustodian(fullKey);

        var services = new ServiceCollection();
        services.AddSingleton(TimeProvider.System);
        services.AddLogging();
        services.AddJsonWebTokens();
        // The host wires its key custodian into both seams. The raw seam rather than a placement call: this
        // suite is about which backend owns a key, not about the security posture a host declares.
        services.AddSingleton<IKeyCustodian>(custodian);
        services.ComposeExternalKeyBackends();
        await using var provider = services.BuildServiceProvider();

        var token = new JsonWebToken
        {
            Header = { Type = "JWT" },
            Payload =
            {
                Subject = "user-1",
                Issuer = Issuer,
                Audiences = ["test-audience"],
                ExpiresAt = TimeProvider.System.GetUtcNow().AddHours(1),
            },
        };

        var creator = provider.GetRequiredService<IJsonWebTokenCreator>();
        var jwt = await creator.IssueAsync(token, publicOnlyKey);

        Assert.Equal(1, custodian.CallCount);
        Assert.Equal(publicOnlyKey.KeyId, custodian.LastKid);
        Assert.Equal(SigningAlgorithms.RS256, custodian.LastAlgorithm);
        Assert.False(publicOnlyKey.HasPrivateKey);

        var validator = provider.GetRequiredService<IJsonWebTokenValidator>();
        var result = await validator.ValidateAsync(jwt, new ValidationParameters
        {
            TokenTypes = TokenTypePolicy.CheckedByCaller,
            Options = ValidationOptions.ValidateIssuer | ValidationOptions.RequireSignedTokens,
            ValidateIssuer = iss => Task.FromResult(iss == Issuer),
            ResolveIssuerSigningKeys = _ => new JsonWebKey[] { publicOnlyKey }.ToAsyncEnumerable(),
        });

        Assert.True(
            result.TryGetSuccess(out _),
            result.TryGetFailure(out var error)
                ? $"Validation failed: {error.Error} - {error.ErrorDescription}"
                : "Validation failed");
    }

    [Fact]
    public async Task PublicOnlySigningKey_WithoutExternalSigner_FailsClosed()
    {
        // A public-only signing key with no external signer wired cannot sign: the seam fails closed rather
        // than silently emitting an unsigned or empty signature.
        var publicOnlyKey = (RsaJsonWebKey)JsonWebKeyFactory
            .CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256)
            .Sanitize(includePrivateKeys: false);

        var services = new ServiceCollection();
        services.AddSingleton(TimeProvider.System);
        services.AddLogging();
        services.AddJsonWebTokens();
        await using var provider = services.BuildServiceProvider();

        var token = new JsonWebToken
        {
            Header = { Type = "JWT" },
            Payload = { Subject = "user-1", Issuer = Issuer },
        };

        var creator = provider.GetRequiredService<IJsonWebTokenCreator>();
        await Assert.ThrowsAsync<InvalidOperationException>(() => creator.IssueAsync(token, publicOnlyKey));
    }

    private sealed class FakeCustodian(RsaJsonWebKey privateKey) : IKeyCustodian
    {
        public bool ServesKeyManagement(string algorithm) => true;

        public int CallCount { get; private set; }
        public string? LastKid { get; private set; }
        public string? LastAlgorithm { get; private set; }

        public Task<byte[]> SignAsync(string keyId, string algorithm, byte[] data, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            CallCount++;
            LastKid = keyId;
            LastAlgorithm = algorithm;

            // RS256 is RSASSA-PKCS1-v1_5 over SHA-256; the library verifies this against the public key.
            using var rsa = privateKey.ToRsa();
            return Task.FromResult(rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        }

        public Task<byte[]?> UnwrapKeyAsync(
            string keyId, string algorithm, JsonWebTokenHeader header, byte[] encryptedKey, CancellationToken cancellationToken)
            => throw new NotSupportedException("This signing custodian holds no decryption keys.");

        public Task<byte[]?> AgreeKeyAsync(
            string keyId, string algorithm, JsonWebKey ephemeralPublicKey, CancellationToken cancellationToken)
            => throw new NotSupportedException("This signing custodian holds no decryption keys.");

        public async IAsyncEnumerable<KeyVersion> GetKeyVersionsAsync(
            string keyName, [EnumeratorCancellation] CancellationToken cancellationToken)
        {
            await Task.CompletedTask;
            yield return new KeyVersion(privateKey.Sanitize(includePrivateKeys: false), DateTimeOffset.MinValue);
        }
    }
}
