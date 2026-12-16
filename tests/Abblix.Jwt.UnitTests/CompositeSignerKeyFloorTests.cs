// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Security.Cryptography;
using Abblix.Jwt.Signing;
using Xunit;

namespace Abblix.Jwt.UnitTests;

// Not redundant with the RsaSigner guard: CompositeSigner exists only when a custodian is wired.
// Without this floor a custodian-held key signs RS256 that RsaSigner then refuses to verify.
public class CompositeSignerKeyFloorTests
{
    private static readonly byte[] SampleData = "the quick brown fox"u8.ToArray();

    // Undersized yet usable by every RSA signing algorithm: PSS with SHA-512 cannot sign with 1024 bits.
    private const int BelowTheFloor = 1536;

    [Fact]
    public async Task SignAsync_AnExternalKeyBelowTheFloor_IsRefusedAtTheSeam()
    {
        var custodian = new RecordingCustodian();
        var composite = new CompositeSigner([new ExternalKeys.ExternalKeySigner(custodian)]);

        var error = await Assert.ThrowsAsync<ArgumentException>(
            () => composite.SignAsync(PublicOnlyKey(BelowTheFloor), SigningAlgorithms.RS256, SampleData,
                TestContext.Current.CancellationToken));

        Assert.Contains(BelowTheFloor.ToString(), error.Message);
        Assert.Contains(KeySizeFloors.MinimumRsaKeyBits.ToString(), error.Message);

        // The composed sentence: two correct pieces can still print "per RFC 7518" twice.
        Assert.Contains("per RFC 7518 Section 3.3", error.Message);
        Assert.DoesNotContain("per RFC 7518 per", error.Message);

        // The refusal has to happen BEFORE the custodian is asked, or a hardware module has already
        // performed the operation this deployment cannot verify.
        Assert.False(custodian.WasAsked);
    }

    // The control: a seam refusing every external key would pass the below-the-floor case.
    [Fact]
    public async Task SignAsync_AnExternalKeyAtTheFloor_ReachesTheCustodian()
    {
        var custodian = new RecordingCustodian();
        var composite = new CompositeSigner([new ExternalKeys.ExternalKeySigner(custodian)]);

        var signature = await composite.SignAsync(
            PublicOnlyKey(KeySizeFloors.MinimumRsaKeyBits), SigningAlgorithms.RS256, SampleData,
            TestContext.Current.CancellationToken);

        Assert.True(custodian.WasAsked);
        Assert.NotEmpty(signature);
    }

    // A key with no alg has no floor citation of its own; building one must not throw over the size refusal.
    [Fact]
    public async Task SignAsync_AnUndersizedKeyWithNoAlgorithm_IsStillRefusedForItsSize()
    {
        var custodian = new RecordingCustodian();
        var composite = new CompositeSigner([new ExternalKeys.ExternalKeySigner(custodian)]);

        var error = await Assert.ThrowsAsync<ArgumentException>(
            () => composite.SignAsync(PublicOnlyKey(BelowTheFloor), SigningAlgorithms.None, SampleData,
                TestContext.Current.CancellationToken));

        Assert.Contains(BelowTheFloor.ToString(), error.Message);
        Assert.Contains(KeySizeFloors.MinimumRsaKeyBits.ToString(), error.Message);

        // Stated positively: this message never starts with "per", so a negative check could not fail.
        Assert.Contains("bits for RSA signatures", error.Message);

        Assert.False(custodian.WasAsked);
    }

    private static RsaJsonWebKey PublicOnlyKey(int bits)
    {
        using var rsa = RSA.Create(bits);
        var parameters = rsa.ExportParameters(false);

        return new RsaJsonWebKey
        {
            KeyId = "custodian-handle",
            Usage = PublicKeyUsages.Signature,
            Algorithm = SigningAlgorithms.RS256,
            Modulus = parameters.Modulus,
            Exponent = parameters.Exponent,
        };
    }

    private sealed class RecordingCustodian : ExternalKeys.IKeyCustodian
    {
        public bool ServesKeyManagement(string algorithm) => true;

        public bool WasAsked { get; private set; }

        public Task<byte[]> SignAsync(
            string keyId, string algorithm, byte[] data, CancellationToken cancellationToken)
        {
            WasAsked = true;
            return Task.FromResult(new byte[] { 1, 2, 3 });
        }

        public Task<byte[]?> UnwrapKeyAsync(
            string keyId, string algorithm, JsonWebTokenHeader header, byte[] encryptedKey,
            CancellationToken cancellationToken)
            => throw new NotSupportedException();

        public Task<byte[]?> AgreeKeyAsync(
            string keyId, string algorithm, JsonWebKey ephemeralPublicKey, CancellationToken cancellationToken)
            => throw new NotSupportedException();

        public IAsyncEnumerable<KeyVersion> GetKeyVersionsAsync(
            string keyName, CancellationToken cancellationToken)
            => throw new NotSupportedException();
    }
}
