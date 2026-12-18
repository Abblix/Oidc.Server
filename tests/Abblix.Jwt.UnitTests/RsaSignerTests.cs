// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using Abblix.Jwt.Signing;
using Xunit;

namespace Abblix.Jwt.UnitTests;

// RFC 7518 sections 3.3 and 3.5: signing with a smaller key throws, as the caller's own mistake; verifying
// returns false, as a peer's undersized key is a signature that does not check out.
public class RsaSignerTests
{
    private static readonly byte[] SampleData = "the quick brown fox"u8.ToArray();

    // Undersized yet usable by every algorithm here: PSS with SHA-512 cannot sign with 1024 bits at all.
    private const int BelowTheFloor = 1536;

    // Built here: the factory refuses to mint an undersized key.
    private static RsaJsonWebKey UndersizedKey(string algorithm)
    {
        using var rsa = System.Security.Cryptography.RSA.Create(BelowTheFloor);
        var parameters = rsa.ExportParameters(true);

        return new RsaJsonWebKey
        {
            KeyId = "undersized",
            Algorithm = algorithm,
            Usage = PublicKeyUsages.Signature,
            Exponent = parameters.Exponent,
            Modulus = parameters.Modulus,
            PrivateExponent = parameters.D,
            FirstPrimeFactor = parameters.P,
            SecondPrimeFactor = parameters.Q,
            FirstFactorCrtExponent = parameters.DP,
            SecondFactorCrtExponent = parameters.DQ,
            FirstCrtCoefficient = parameters.InverseQ,
        };
    }

    // Every algorithm, since a guard written for one family silently leaves the other open.
    public static TheoryData<string> Algorithms =>
    [
        SigningAlgorithms.RS256,
        SigningAlgorithms.RS384,
        SigningAlgorithms.RS512,
        SigningAlgorithms.PS256,
        SigningAlgorithms.PS384,
        SigningAlgorithms.PS512,
    ];

    [Theory]
    [MemberData(nameof(Algorithms))]
    public void Sign_KeyBelowTheFloor_IsRefused(string algorithm)
    {
        var signer = new RsaSigner(algorithm);
        var key = UndersizedKey(algorithm);

        var error = Assert.Throws<ArgumentException>(() => signer.Sign(key, SampleData));

        // The message has to name the floor and what was supplied, or an operator reading it learns
        // only that something was refused.
        Assert.Contains("2048", error.Message);
        Assert.Contains(BelowTheFloor.ToString(), error.Message);

        // Which key, out of however many the deployment holds.
        Assert.Contains("undersized", error.Message);
    }

    // RSA.KeySize counts imported octets: Windows CNG keeps a modulus's leading zeros and Linux strips them,
    // so a padded weak key must be measured by its value.
    [Theory]
    [MemberData(nameof(Algorithms))]
    public void Verify_APaddedModulusHidingAWeakKey_IsStillRefused(string algorithm)
    {
        using var weak = System.Security.Cryptography.RSA.Create(BelowTheFloor);
        var parameters = weak.ExportParameters(false);

        // Left-padded to the octet count of a 2048-bit key.
        var padded = new byte[2048 / 8];
        parameters.Modulus!.CopyTo(padded, padded.Length - parameters.Modulus.Length);

        var key = new RsaJsonWebKey
        {
            KeyId = "padded",
            Usage = PublicKeyUsages.Signature,
            Algorithm = algorithm,
            Modulus = padded,
            Exponent = parameters.Exponent,
        };

        // The signature is genuinely correct for that key, so what the test measures is the refusal.
        using var privateKey = System.Security.Cryptography.RSA.Create();
        privateKey.ImportParameters(weak.ExportParameters(true));
        var signature = privateKey.SignData(SampleData, HashOf(algorithm), PaddingOf(algorithm));

        Assert.Equal(BelowTheFloor, key.ModulusBitLength());
        Assert.False(new RsaSigner(algorithm).Verify(key, SampleData, signature));

        // Holds on every platform: the measured modulus never exceeds what the import reports.
        using var imported = key.ToRsa();
        Assert.True(key.ModulusBitLength() <= imported.KeySize);
    }

    // The control: a signer that refused everything would pass the below-the-floor case.
    [Theory]
    [MemberData(nameof(Algorithms))]
    public void Sign_KeyAtTheFloor_Signs(string algorithm)
    {
        var signer = new RsaSigner(algorithm);
        var key = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, algorithm, keySize: 2048);

        var signature = signer.Sign(key, SampleData);

        Assert.NotEmpty(signature);
        Assert.True(signer.Verify(key, SampleData, signature));
    }

    // A peer's undersized key must get no signature accepted, so the signature here is genuinely correct.
    [Theory]
    [MemberData(nameof(Algorithms))]
    public void Verify_KeyBelowTheFloor_IsRefusedWithoutChecking(string algorithm)
    {
        var key = UndersizedKey(algorithm);

        // Produced outside the guarded path, because signing through it would throw - which is the
        // point: the only way an undersized signature reaches this deployment is from somewhere else.
        using var rsa = key.ToRsa();
        var signature = rsa.SignData(SampleData, HashOf(algorithm), PaddingOf(algorithm));

        Assert.False(new RsaSigner(algorithm).Verify(key, SampleData, signature));
    }

    private static System.Security.Cryptography.HashAlgorithmName HashOf(string algorithm) => algorithm switch
    {
        SigningAlgorithms.RS256 or SigningAlgorithms.PS256 => System.Security.Cryptography.HashAlgorithmName.SHA256,
        SigningAlgorithms.RS384 or SigningAlgorithms.PS384 => System.Security.Cryptography.HashAlgorithmName.SHA384,
        _ => System.Security.Cryptography.HashAlgorithmName.SHA512,
    };

    private static System.Security.Cryptography.RSASignaturePadding PaddingOf(string algorithm)
        => algorithm.StartsWith("PS", StringComparison.Ordinal)
            ? System.Security.Cryptography.RSASignaturePadding.Pss
            : System.Security.Cryptography.RSASignaturePadding.Pkcs1;
}
