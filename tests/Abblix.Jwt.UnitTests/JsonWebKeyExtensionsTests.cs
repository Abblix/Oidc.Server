// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Xunit;

namespace Abblix.Jwt.UnitTests;

// RFC 7517 section 4.2: use is a single value, never a list such as "sig enc".
public class JsonWebKeyExtensionsTests
{
    [Theory]
    [InlineData(X509KeyUsageFlags.DigitalSignature, PublicKeyUsages.Signature)]
    [InlineData(X509KeyUsageFlags.KeyEncipherment, PublicKeyUsages.Encryption)]
    [InlineData(X509KeyUsageFlags.DataEncipherment, PublicKeyUsages.Encryption)]
    [InlineData(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, null)]
    [InlineData(
        X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment | X509KeyUsageFlags.DataEncipherment,
        null)]
    [InlineData(X509KeyUsageFlags.None, PublicKeyUsages.Signature)]
    public void ToJsonWebKey_DerivesUseFromKeyUsageExtension(X509KeyUsageFlags flags, string? expectedUse)
    {
        using var certificate = CreateRsaCertificate(flags);

        var jwk = certificate.ToJsonWebKey();

        // A certificate that permits both roles yields no use (unrestricted), not the invalid "sig enc" string.
        // A single encipherment flag is enough to mark encryption.
        Assert.Equal(expectedUse, jwk.Usage);
    }

    [Fact]
    public void ToJsonWebKey_DefaultsToSignatureUse_WhenCertificateHasNoKeyUsageExtension()
    {
        using var certificate = CreateRsaCertificate(keyUsage: null);

        var jwk = certificate.ToJsonWebKey();

        Assert.Equal(PublicKeyUsages.Signature, jwk.Usage);
    }

    private static X509Certificate2 CreateRsaCertificate(X509KeyUsageFlags? keyUsage)
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest(
            "CN=Abblix Test", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

        if (keyUsage is { } flags)
            request.CertificateExtensions.Add(new X509KeyUsageExtension(flags, critical: false));

        // Fixed validity window: ToJsonWebKey does not read it, so this introduces no clock dependency.
        var notBefore = new DateTimeOffset(2020, 1, 1, 0, 0, 0, TimeSpan.Zero);
        var notAfter = new DateTimeOffset(2100, 1, 1, 0, 0, 0, TimeSpan.Zero);
        return request.CreateSelfSigned(notBefore, notAfter);
    }

    // RFC 7518 sections 3.1 and 3.4 bind each algorithm to a key type and curve, so the material settles what
    // a missing alg leaves open; a key imported from an RSA certificate never declares one.
    [Theory]
    [InlineData(SigningAlgorithms.RS256, true)]
    [InlineData(SigningAlgorithms.PS512, true)]
    [InlineData(SigningAlgorithms.ES256, false)]
    [InlineData(SigningAlgorithms.HS256, false)]
    [InlineData(SigningAlgorithms.None, false)]
    [InlineData("made-up", false)]
    public void RsaKey_SupportsExactlyTheAlgorithmsItsMaterialCanPerform(string algorithm, bool expected)
    {
        var key = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature) with { Algorithm = null };

        Assert.Equal(expected, RegisteredAlgorithms.Signing.CanSign(key, algorithm));
    }

    // Key type is not enough for ECDSA: the algorithm also names the curve.
    [Theory]
    [InlineData(EllipticCurveTypes.P256, SigningAlgorithms.ES256, true)]
    [InlineData(EllipticCurveTypes.P256, SigningAlgorithms.ES384, false)]
    [InlineData(EllipticCurveTypes.P384, SigningAlgorithms.ES384, true)]
    [InlineData(EllipticCurveTypes.P521, SigningAlgorithms.ES512, true)]
    [InlineData(EllipticCurveTypes.P256, SigningAlgorithms.RS256, false)]
    public void EllipticCurveKey_IsJudgedByItsCurve(string curve, string algorithm, bool expected)
    {
        var key = JsonWebKeyFactory.CreateEllipticCurve(curve, SigningAlgorithms.ES256) with { Algorithm = null };

        Assert.Equal(expected, RegisteredAlgorithms.Signing.CanSign(key, algorithm));
    }

    // RFC 8725 section 3.1: a declared algorithm is the only one, and only if the material performs it.
    [Theory]
    [InlineData(SigningAlgorithms.RS256, SigningAlgorithms.RS256, true)]
    [InlineData(SigningAlgorithms.RS384, SigningAlgorithms.RS256, false)]
    public void RsaKeyDeclaringAnAlgorithm_IsUsedWithThatOneAlone(string declared, string algorithm, bool expected)
    {
        var key = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature) with { Algorithm = declared };

        Assert.Equal(expected, RegisteredAlgorithms.Signing.CanSign(key, algorithm));
    }

    [Fact]
    public void EllipticCurveKeyDeclaringAnRsaAlgorithm_IsRefusedForIt()
    {
        var key = JsonWebKeyFactory.CreateEllipticCurve(EllipticCurveTypes.P256, SigningAlgorithms.ES256)
            with { Algorithm = SigningAlgorithms.RS256 };

        Assert.False(RegisteredAlgorithms.Signing.CanSign(key, SigningAlgorithms.RS256));
    }

    // RFC 7518 sections 3.3 and 3.5: "A key of size 2048 bits or larger MUST be used".
    [Theory]
    [InlineData(SigningAlgorithms.RS256)]
    [InlineData(SigningAlgorithms.PS256)]
    public void AnRsaKeyBelow2048Bits_IsNotChosen(string algorithm)
    {
        // The key factory refuses to create one this short, so its modulus is written out: 1024 bits, high bit set
        var shortKey = new RsaJsonWebKey { Exponent = [1, 0, 1], Modulus = [0x80, .. new byte[127]] };
        var floorKey = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, null, 2048);

        Assert.False(RegisteredAlgorithms.Signing.CanSign(shortKey, algorithm));
        Assert.False(RegisteredAlgorithms.Signing.CanSign(shortKey with { Algorithm = algorithm }, algorithm));
        Assert.True(RegisteredAlgorithms.Signing.CanSign(floorKey, algorithm));
    }

    // RFC 7518 section 3.2 requires a key at least the hash size; custodian-held bytes are not judged here.
    [Theory]
    [InlineData(SigningAlgorithms.HS256, 31, false)]
    [InlineData(SigningAlgorithms.HS256, 32, true)]
    [InlineData(SigningAlgorithms.HS384, 32, false)]
    [InlineData(SigningAlgorithms.HS512, 48, false)]
    [InlineData(SigningAlgorithms.HS512, 64, true)]
    public void AnHmacKey_IsChosenFromTheHashOutputSize(string algorithm, int keySize, bool expected)
    {
        var key = new OctetJsonWebKey { KeyValue = new byte[keySize] };

        Assert.Equal(expected, RegisteredAlgorithms.Signing.CanSign(key, algorithm));
    }

    [Fact]
    public void AnHmacKeyACustodianHolds_IsChosen()
        => Assert.True(RegisteredAlgorithms.Signing.CanSign(new OctetJsonWebKey { KeyId = "held" }, SigningAlgorithms.HS512));

    // An AKP key must declare its algorithm.
    [Theory]
    [MemberData(nameof(DefaultAlgorithms))]
    public void EveryDefaultAlgorithm_IsMetBySomeKey(string algorithm)
    {
        if (MlDsaParameters.For(algorithm) != null)
        {
            var akp = JsonWebKeyFactory.CreateMlDsa(algorithm);
            Assert.True(RegisteredAlgorithms.Signing.CanSign(akp, algorithm));
            Assert.False(RegisteredAlgorithms.Signing.CanSign(akp with { Algorithm = null }, algorithm));
            return;
        }

        JsonWebKey[] keys =
        [
            JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature),
            JsonWebKeyFactory.CreateEllipticCurve(EllipticCurveTypes.P256, SigningAlgorithms.ES256),
            JsonWebKeyFactory.CreateEllipticCurve(EllipticCurveTypes.P384, SigningAlgorithms.ES384),
            JsonWebKeyFactory.CreateEllipticCurve(EllipticCurveTypes.P521, SigningAlgorithms.ES512),
            JsonWebKeyFactory.CreateHmac(SigningAlgorithms.HS512),
        ];

        Assert.Contains(keys, key => RegisteredAlgorithms.Signing.CanSign(key with { Algorithm = null }, algorithm));
    }

    public static TheoryData<string> DefaultAlgorithms
        => new(RegisteredAlgorithms.Signing.Algorithms.Where(algorithm => algorithm != SigningAlgorithms.None));
}
