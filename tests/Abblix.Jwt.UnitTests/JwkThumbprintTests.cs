// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Buffers.Text;
using Xunit;

namespace Abblix.Jwt.UnitTests;

// RFC 7638 section 3.2: only the required members enter the canonical form, so metadata such as use, alg,
// kid or x5c never changes the thumbprint.
public class JwkThumbprintTests
{
    // The Y coordinate of the RFC 9449 section 6.1 reference EC key.
    private const string EcReferenceY = "9VE4jf_Ok_o64zbTTlcuNJajHmt6v9TDVrU0CdvGRDA";


    // RFC 7638 section 3.1 reference vector; its alg, kid and use must not affect the result.
    [Fact]
    public void ComputeJwkThumbprintBase64Url_RsaRfc7638Section31_MatchesReferenceVector()
    {
        var key = new RsaJsonWebKey
        {
            Modulus = Base64Url.DecodeFromChars(
                "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbf" +
                "AAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknj" +
                "hMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65" +
                "YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQ" +
                "vRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lF" +
                "d2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzK" +
                "nqDKgw"),
            Exponent = Base64Url.DecodeFromChars("AQAB"),
            Algorithm = SigningAlgorithms.RS256,
            KeyId = "2011-04-29",
            Usage = PublicKeyUsages.Signature,
        };

        Assert.Equal(
            "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs",
            key.ComputeJwkThumbprintBase64Url());
    }

    // RFC 9449 section 6.1 vector: the cnf.jkt of its DPoP example, over the key of its section A.1.
    [Fact]
    public void ComputeJwkThumbprintBase64Url_EcRfc9449Section61_MatchesReferenceVector()
    {
        var key = new EllipticCurveJsonWebKey
        {
            Curve = EllipticCurveTypes.P256,
            X = Base64Url.DecodeFromChars("l8tFrhx-34tV3hRICRDY9zCkDlpBhF42UQUfWVAWBFs"),
            Y = Base64Url.DecodeFromChars(EcReferenceY),
        };

        Assert.Equal(
            "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I",
            key.ComputeJwkThumbprintBase64Url());
    }

    // No oct vector is published in RFC 7638 or RFC 9449: this one is SHA-256 of the canonical JSON
    // {"k":"GawgguFyGrWKav7AX4VKUg","kty":"oct"}, computed independently.
    [Fact]
    public void ComputeJwkThumbprintBase64Url_Oct_MatchesIndependentlyComputedVector()
    {
        var key = new OctetJsonWebKey
        {
            KeyValue = Base64Url.DecodeFromChars("GawgguFyGrWKav7AX4VKUg"),
        };

        Assert.Equal(
            "k1JnWRfC-5zzmL72vXIuBgTLfVROXBakS4OmGcrMCoc",
            key.ComputeJwkThumbprintBase64Url());
    }

    [Fact]
    public void ComputeJwkThumbprint_OptionalMembersDoNotAffectResult()
    {
        // Two keys with identical required members but different optional members must
        // produce the same thumbprint per RFC 7638 section 3.1.
        var minimal = new EllipticCurveJsonWebKey
        {
            Curve = EllipticCurveTypes.P256,
            X = Base64Url.DecodeFromChars("l8tFrhx-34tV3hRICRDY9zCkDlpBhF42UQUfWVAWBFs"),
            Y = Base64Url.DecodeFromChars(EcReferenceY),
        };
        var withOptionals = minimal with
        {
            KeyId = "test-kid",
            Algorithm = SigningAlgorithms.ES256,
            Usage = PublicKeyUsages.Signature,
        };

        Assert.Equal(minimal.ComputeJwkThumbprint(), withOptionals.ComputeJwkThumbprint());
    }

    [Fact]
    public void ComputeJwkThumbprint_RsaMissingModulus_Throws()
    {
        var key = new RsaJsonWebKey { Exponent = Base64Url.DecodeFromChars("AQAB") };

        Assert.Throws<InvalidOperationException>(() => key.ComputeJwkThumbprint());
    }

    [Fact]
    public void ComputeJwkThumbprint_RsaMissingExponent_Throws()
    {
        var key = new RsaJsonWebKey { Modulus = Base64Url.DecodeFromChars("AQAB") };

        Assert.Throws<InvalidOperationException>(() => key.ComputeJwkThumbprint());
    }

    [Fact]
    public void ComputeJwkThumbprint_EcMissingCurve_Throws()
    {
        var key = new EllipticCurveJsonWebKey
        {
            X = Base64Url.DecodeFromChars("l8tFrhx-34tV3hRICRDY9zCkDlpBhF42UQUfWVAWBFs"),
            Y = Base64Url.DecodeFromChars(EcReferenceY),
        };

        Assert.Throws<InvalidOperationException>(() => key.ComputeJwkThumbprint());
    }

    [Fact]
    public void ComputeJwkThumbprint_EcMissingX_Throws()
    {
        var key = new EllipticCurveJsonWebKey
        {
            Curve = EllipticCurveTypes.P256,
            Y = Base64Url.DecodeFromChars(EcReferenceY),
        };

        Assert.Throws<InvalidOperationException>(() => key.ComputeJwkThumbprint());
    }

    [Fact]
    public void ComputeJwkThumbprint_OctMissingKeyValue_Throws()
    {
        var key = new OctetJsonWebKey();

        Assert.Throws<InvalidOperationException>(() => key.ComputeJwkThumbprint());
    }
}
