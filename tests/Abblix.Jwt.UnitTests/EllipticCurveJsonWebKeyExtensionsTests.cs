// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Security.Cryptography;
using Xunit;

namespace Abblix.Jwt.UnitTests;

public class EllipticCurveJsonWebKeyExtensionsTests
{
    public static TheoryData<string, string, string> SupportedCurves => new()
    {
        { EllipticCurveOids.P256, EllipticCurveTypes.P256, SigningAlgorithms.ES256 },
        { EllipticCurveOids.P384, EllipticCurveTypes.P384, SigningAlgorithms.ES384 },
        { EllipticCurveOids.P521, EllipticCurveTypes.P521, SigningAlgorithms.ES512 },
    };

    // RFC 7518 section 3.4 binds one ECDSA algorithm to each curve.
    [Theory]
    [MemberData(nameof(SupportedCurves))]
    public void AnImportedKey_IsNamedAfterItsCurve(string oid, string curve, string algorithm)
    {
        using var ecdsa = ECDsa.Create(ECCurve.CreateFromValue(oid));

        var key = new EllipticCurveJsonWebKey().Apply(ecdsa.ExportParameters(false));

        Assert.Equal(curve, key.Curve);
        Assert.Equal(algorithm, key.Algorithm);
    }

    [Fact]
    public void GeneratingAKeyOnAnUnsupportedCurve_IsRefused()
        => Assert.Throws<ArgumentException>(
            () => JsonWebKeyFactory.CreateEllipticCurve("secp256k1", SigningAlgorithms.ES256));

    [Fact]
    public void AnImportedKeyOnAnUnsupportedCurve_IsRefused()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.brainpoolP256r1);
        var parameters = ecdsa.ExportParameters(false);

        Assert.Throws<InvalidOperationException>(() => new EllipticCurveJsonWebKey().Apply(parameters));
    }

    [Fact]
    public void AKeyOnAnUnsupportedCurve_IsRefusedAsPlatformParameters()
    {
        var key = new EllipticCurveJsonWebKey { Curve = "secp256k1", X = [1], Y = [1] };

        Assert.Throws<InvalidOperationException>(() => key.ToEcParameters());
    }
}
