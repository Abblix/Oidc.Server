// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Xunit;

namespace Abblix.Jwt.UnitTests;

public class JsonWebKeySerializationTests
{
    private const string RsaKeyId = "rsa-key-1";
    private const string EcKeyId = "ec-key-1";
    private const string CurveP256 = EllipticCurveTypes.P256;
    private const string OctKeyId = "oct-key-1";
    private const string HmacAlgorithm = SigningAlgorithms.HS256;
    private const string RsaAlgorithm = SigningAlgorithms.RS256;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = null,
        DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull,
    };

    // RFC 7518 section 6.3 names the RSA members.
    [Fact]
    public void RsaJsonWebKey_Serialization_ProducesCorrectPropertyNames()
    {
        var key = new RsaJsonWebKey
        {
            KeyId = RsaKeyId,
            Usage = "sig",
            Algorithm = RsaAlgorithm,
            Exponent = Encoding.UTF8.GetBytes("AQAB"),
            Modulus = Encoding.UTF8.GetBytes("modulus-value"),
            PrivateExponent = Encoding.UTF8.GetBytes("private-exponent"),
            FirstPrimeFactor = Encoding.UTF8.GetBytes("p-value"),
            SecondPrimeFactor = Encoding.UTF8.GetBytes("q-value"),
            FirstFactorCrtExponent = Encoding.UTF8.GetBytes("dp-value"),
            SecondFactorCrtExponent = Encoding.UTF8.GetBytes("dq-value"),
            FirstCrtCoefficient = Encoding.UTF8.GetBytes("qi-value"),
        };

        var json = JsonSerializer.Serialize<JsonWebKey>(key, JsonOptions);
        var jsonDoc = JsonDocument.Parse(json);

        Assert.Equal("RSA", jsonDoc.RootElement.GetProperty("kty").GetString());
        Assert.Equal("rsa-key-1", jsonDoc.RootElement.GetProperty("kid").GetString());
        Assert.Equal("sig", jsonDoc.RootElement.GetProperty("use").GetString());
        Assert.Equal(RsaAlgorithm, jsonDoc.RootElement.GetProperty("alg").GetString());
        Assert.True(jsonDoc.RootElement.TryGetProperty("e", out _));
        Assert.True(jsonDoc.RootElement.TryGetProperty("n", out _));
        Assert.True(jsonDoc.RootElement.TryGetProperty("d", out _));
        Assert.True(jsonDoc.RootElement.TryGetProperty("p", out _));
        Assert.True(jsonDoc.RootElement.TryGetProperty("q", out _));
        Assert.True(jsonDoc.RootElement.TryGetProperty("dp", out _));
        Assert.True(jsonDoc.RootElement.TryGetProperty("dq", out _));
        Assert.True(jsonDoc.RootElement.TryGetProperty("qi", out _));
    }

    // RFC 7518 section 6.2 names the elliptic curve members.
    [Fact]
    public void EllipticCurveJsonWebKey_Serialization_ProducesCorrectPropertyNames()
    {
        var key = new EllipticCurveJsonWebKey
        {
            KeyId = EcKeyId,
            Usage = "sig",
            Algorithm = "ES256",
            Curve = CurveP256,
            X = Encoding.UTF8.GetBytes("x-coordinate"),
            Y = Encoding.UTF8.GetBytes("y-coordinate"),
            PrivateKey = Encoding.UTF8.GetBytes("private-key"),
        };

        var json = JsonSerializer.Serialize<JsonWebKey>(key, JsonOptions);
        var jsonDoc = JsonDocument.Parse(json);

        Assert.Equal("EC", jsonDoc.RootElement.GetProperty("kty").GetString());
        Assert.Equal("ec-key-1", jsonDoc.RootElement.GetProperty("kid").GetString());
        Assert.Equal("sig", jsonDoc.RootElement.GetProperty("use").GetString());
        Assert.Equal("ES256", jsonDoc.RootElement.GetProperty("alg").GetString());
        Assert.Equal(CurveP256, jsonDoc.RootElement.GetProperty("crv").GetString());
        Assert.True(jsonDoc.RootElement.TryGetProperty("x", out _));
        Assert.True(jsonDoc.RootElement.TryGetProperty("y", out _));
        Assert.True(jsonDoc.RootElement.TryGetProperty("d", out _));
    }

    // RFC 7518 section 6.4 names the symmetric key member.
    [Fact]
    public void OctetJsonWebKey_Serialization_ProducesCorrectPropertyNames()
    {
        var key = new OctetJsonWebKey
        {
            KeyId = OctKeyId,
            Usage = "sig",
            Algorithm = HmacAlgorithm,
            KeyValue = Encoding.UTF8.GetBytes("secret-value"),
        };

        var json = JsonSerializer.Serialize<JsonWebKey>(key, JsonOptions);
        var jsonDoc = JsonDocument.Parse(json);

        Assert.Equal("oct", jsonDoc.RootElement.GetProperty("kty").GetString());
        Assert.Equal("oct-key-1", jsonDoc.RootElement.GetProperty("kid").GetString());
        Assert.Equal("sig", jsonDoc.RootElement.GetProperty("use").GetString());
        Assert.Equal(HmacAlgorithm, jsonDoc.RootElement.GetProperty("alg").GetString());
        Assert.True(jsonDoc.RootElement.TryGetProperty("k", out _));
    }

    // RFC 7517 section 4.1: the required kty member selects the key type.
    [Theory]
    [InlineData("""{"kty":"RSA","kid":"test"}""", typeof(RsaJsonWebKey))]
    [InlineData("""{"kty":"EC","kid":"test"}""", typeof(EllipticCurveJsonWebKey))]
    [InlineData("""{"kty":"oct","kid":"test"}""", typeof(OctetJsonWebKey))]
    public void JsonWebKey_PolymorphicDeserialization_CreatesCorrectType(string json, Type expectedType)
    {
        var key = JsonSerializer.Deserialize<JsonWebKey>(json, JsonOptions);

        Assert.NotNull(key);
        Assert.IsType(expectedType, key);
        Assert.Equal("test", key.KeyId);
    }

    // RFC 7517 section 4.1: kty values are case-sensitive.
    [Theory]
    [InlineData("""{"kty":"rsa","kid":"test"}""")]
    [InlineData("""{"kty":"Rsa","kid":"test"}""")]
    [InlineData("""{"kty":"ec","kid":"test"}""")]
    [InlineData("""{"kty":"Ec","kid":"test"}""")]
    [InlineData("""{"kty":"OCT","kid":"test"}""")]
    [InlineData("""{"kty":"Oct","kid":"test"}""")]
    public void JsonWebKey_Deserialization_CaseSensitiveKty_ThrowsOrReturnsNull(string json)
    {
        Assert.Throws<JsonException>(() => JsonSerializer.Deserialize<JsonWebKey>(json, JsonOptions));
    }

    // A client's key that cannot be read must fail as JsonException, the one exception callers expect.
    [Theory]
    [InlineData("""{"kty":5}""")]
    [InlineData("""{"kty":"RSA","n":5,"e":"AQAB"}""")]
    [InlineData("""{"kty":"RSA","n":"!!!","e":"AQAB"}""")]
    [InlineData("""{"kty":"EC","crv":"P-256","x":{},"y":"AQAB"}""")]
    [InlineData("""{"kty":"oct","k":true}""")]
    [InlineData("""{"kty":"RSA","x5c":[5]}""")]
    public void AKeyThatCannotBeRead_IsRefusedAsMalformedJson(string json)
        => Assert.Throws<JsonException>(() => JsonSerializer.Deserialize<JsonWebKey>(json, JsonOptions));

    [Fact]
    public void RsaJsonWebKey_RoundTrip_PreservesAllProperties()
    {
        var original = new RsaJsonWebKey
        {
            KeyId = RsaKeyId,
            Usage = "sig",
            Algorithm = RsaAlgorithm,
            Exponent = [1, 0, 1],
            Modulus = [0xAB, 0xCD, 0xEF],
            PrivateExponent = [0x12, 0x34, 0x56],
            FirstPrimeFactor = [0xAA],
            SecondPrimeFactor = [0xBB],
            FirstFactorCrtExponent = [0xCC],
            SecondFactorCrtExponent = [0xDD],
            FirstCrtCoefficient = [0xEE],
        };

        var json = JsonSerializer.Serialize<JsonWebKey>(original, JsonOptions);
        var deserialized = JsonSerializer.Deserialize<JsonWebKey>(json, JsonOptions) as RsaJsonWebKey;

        Assert.NotNull(deserialized);
        Assert.Equal(original.KeyId, deserialized.KeyId);
        Assert.Equal(original.Usage, deserialized.Usage);
        Assert.Equal(original.Algorithm, deserialized.Algorithm);
        Assert.Equal(original.Exponent, deserialized.Exponent);
        Assert.Equal(original.Modulus, deserialized.Modulus);
        Assert.Equal(original.PrivateExponent, deserialized.PrivateExponent);
        Assert.Equal(original.FirstPrimeFactor, deserialized.FirstPrimeFactor);
        Assert.Equal(original.SecondPrimeFactor, deserialized.SecondPrimeFactor);
        Assert.Equal(original.FirstFactorCrtExponent, deserialized.FirstFactorCrtExponent);
        Assert.Equal(original.SecondFactorCrtExponent, deserialized.SecondFactorCrtExponent);
        Assert.Equal(original.FirstCrtCoefficient, deserialized.FirstCrtCoefficient);
    }

    [Fact]
    public void EllipticCurveJsonWebKey_RoundTrip_PreservesAllProperties()
    {
        var original = new EllipticCurveJsonWebKey
        {
            KeyId = EcKeyId,
            Usage = "sig",
            Algorithm = "ES256",
            Curve = CurveP256,
            X = [0x11, 0x22, 0x33],
            Y = [0x44, 0x55, 0x66],
            PrivateKey = [0x77, 0x88, 0x99],
        };

        var json = JsonSerializer.Serialize<JsonWebKey>(original, JsonOptions);
        var deserialized = JsonSerializer.Deserialize<JsonWebKey>(json, JsonOptions) as EllipticCurveJsonWebKey;

        Assert.NotNull(deserialized);
        Assert.Equal(original.KeyId, deserialized.KeyId);
        Assert.Equal(original.Usage, deserialized.Usage);
        Assert.Equal(original.Algorithm, deserialized.Algorithm);
        Assert.Equal(original.Curve, deserialized.Curve);
        Assert.Equal(original.X, deserialized.X);
        Assert.Equal(original.Y, deserialized.Y);
        Assert.Equal(original.PrivateKey, deserialized.PrivateKey);
    }

    [Fact]
    public void OctetJsonWebKey_RoundTrip_PreservesAllProperties()
    {
        var original = new OctetJsonWebKey
        {
            KeyId = OctKeyId,
            Usage = "sig",
            Algorithm = HmacAlgorithm,
            KeyValue = [0xAA, 0xBB, 0xCC, 0xDD],
        };

        var json = JsonSerializer.Serialize<JsonWebKey>(original, JsonOptions);
        var deserialized = JsonSerializer.Deserialize<JsonWebKey>(json, JsonOptions) as OctetJsonWebKey;

        Assert.NotNull(deserialized);
        Assert.Equal(original.KeyId, deserialized.KeyId);
        Assert.Equal(original.Usage, deserialized.Usage);
        Assert.Equal(original.Algorithm, deserialized.Algorithm);
        Assert.Equal(original.KeyValue, deserialized.KeyValue);
    }

    [Fact]
    public void RsaJsonWebKey_SanitizePublic_RemovesPrivateKeysFromSerialization()
    {
        var key = new RsaJsonWebKey
        {
            KeyId = RsaKeyId,
            Exponent = [1, 0, 1],
            Modulus = [0xAB, 0xCD],
            PrivateExponent = [0x12, 0x34],
            FirstPrimeFactor = [0xAA],
            SecondPrimeFactor = [0xBB],
        };

        var sanitized = key.Sanitize(includePrivateKeys: false);
        var json = JsonSerializer.Serialize<JsonWebKey>(sanitized, JsonOptions);
        var jsonDoc = JsonDocument.Parse(json);

        Assert.True(jsonDoc.RootElement.TryGetProperty("e", out _));
        Assert.True(jsonDoc.RootElement.TryGetProperty("n", out _));

        Assert.False(jsonDoc.RootElement.TryGetProperty("d", out _));
        Assert.False(jsonDoc.RootElement.TryGetProperty("p", out _));
        Assert.False(jsonDoc.RootElement.TryGetProperty("q", out _));
        Assert.False(jsonDoc.RootElement.TryGetProperty("dp", out _));
        Assert.False(jsonDoc.RootElement.TryGetProperty("dq", out _));
        Assert.False(jsonDoc.RootElement.TryGetProperty("qi", out _));
    }

    [Fact]
    public void RsaJsonWebKey_SanitizePrivate_PreservesPrivateKeysInSerialization()
    {
        var key = new RsaJsonWebKey
        {
            KeyId = RsaKeyId,
            Exponent = [1, 0, 1],
            Modulus = [0xAB, 0xCD],
            PrivateExponent = [0x12, 0x34],
            FirstPrimeFactor = [0xAA],
        };

        var sanitized = key.Sanitize(includePrivateKeys: true);
        var json = JsonSerializer.Serialize<JsonWebKey>(sanitized, JsonOptions);
        var jsonDoc = JsonDocument.Parse(json);

        Assert.True(jsonDoc.RootElement.TryGetProperty("e", out _));
        Assert.True(jsonDoc.RootElement.TryGetProperty("n", out _));
        Assert.True(jsonDoc.RootElement.TryGetProperty("d", out _));
        Assert.True(jsonDoc.RootElement.TryGetProperty("p", out _));
    }

    [Fact]
    public void EllipticCurveJsonWebKey_SanitizePublic_RemovesPrivateKeyFromSerialization()
    {
        var key = new EllipticCurveJsonWebKey
        {
            KeyId = EcKeyId,
            Curve = CurveP256,
            X = [0x11, 0x22],
            Y = [0x33, 0x44],
            PrivateKey = [0x55, 0x66],
        };

        var sanitized = key.Sanitize(includePrivateKeys: false);
        var json = JsonSerializer.Serialize<JsonWebKey>(sanitized, JsonOptions);
        var jsonDoc = JsonDocument.Parse(json);

        Assert.True(jsonDoc.RootElement.TryGetProperty("x", out _));
        Assert.True(jsonDoc.RootElement.TryGetProperty("y", out _));
        Assert.True(jsonDoc.RootElement.TryGetProperty("crv", out _));

        Assert.False(jsonDoc.RootElement.TryGetProperty("d", out _));
    }

    [Fact]
    public void OctetJsonWebKey_SanitizePublic_RemovesKeyValueFromSerialization()
    {
        var key = new OctetJsonWebKey
        {
            KeyId = OctKeyId,
            Algorithm = HmacAlgorithm,
            KeyValue = [0xAA, 0xBB, 0xCC],
        };

        var sanitized = key.Sanitize(includePrivateKeys: false);
        var json = JsonSerializer.Serialize<JsonWebKey>(sanitized, JsonOptions);
        var jsonDoc = JsonDocument.Parse(json);

        // A symmetric key has no public part, so k goes entirely.
        Assert.False(jsonDoc.RootElement.TryGetProperty("k", out _));
    }

    [Fact]
    public void JsonWebKey_Deserialization_MissingKty_Throws()
    {
        var json = """{"kid":"test","alg":"RS256"}""";

        Assert.Throws<JsonException>(() => JsonSerializer.Deserialize<JsonWebKey>(json, JsonOptions));
    }

    [Fact]
    public void JsonWebKey_Deserialization_UnknownKty_Throws()
    {
        var json = """{"kty":"UNKNOWN","kid":"test"}""";

        Assert.Throws<JsonException>(() => JsonSerializer.Deserialize<JsonWebKey>(json, JsonOptions));
    }

    [Fact]
    public void JsonWebKey_X509CertificateChain_RoundTrip()
    {
        var original = new RsaJsonWebKey
        {
            KeyId = RsaKeyId,
            Exponent = [1, 0, 1],
            Modulus = [0xAB, 0xCD],
            Certificates =
            [
                [0x30, 0x82, 0x01, 0x0A],
                [0x30, 0x82, 0x02, 0x0B]
            ],
            Thumbprint = [0xAA, 0xBB, 0xCC, 0xDD],
        };

        var json = JsonSerializer.Serialize<JsonWebKey>(original, JsonOptions);
        var deserialized = JsonSerializer.Deserialize<JsonWebKey>(json, JsonOptions) as RsaJsonWebKey;

        Assert.NotNull(deserialized);
        Assert.NotNull(deserialized.Certificates);
        Assert.Equal(2, deserialized.Certificates.Length);
        Assert.Equal(original.Certificates[0], deserialized.Certificates[0]);
        Assert.Equal(original.Certificates[1], deserialized.Certificates[1]);
        Assert.Equal(original.Thumbprint, deserialized.Thumbprint);
    }

    [Fact]
    public void RsaJsonWebKey_DirectSerialization_IncludesKty()
    {
        var key = new RsaJsonWebKey
        {
            KeyId = RsaKeyId,
            Exponent = [1, 0, 1],
            Modulus = [0xAB, 0xCD],
        };

        var json = JsonSerializer.Serialize(key, JsonOptions);
        var jsonDoc = JsonDocument.Parse(json);

        Assert.True(jsonDoc.RootElement.TryGetProperty("kty", out var ktyProp));
        Assert.Equal("RSA", ktyProp.GetString());
    }

    [Fact]
    public void RsaJsonWebKey_PolymorphicSerialization_IncludesKty()
    {
        var key = new RsaJsonWebKey
        {
            KeyId = RsaKeyId,
            Exponent = [1, 0, 1],
            Modulus = [0xAB, 0xCD],
        };

        var json = JsonSerializer.Serialize<JsonWebKey>(key, JsonOptions);
        var jsonDoc = JsonDocument.Parse(json);

        Assert.True(jsonDoc.RootElement.TryGetProperty("kty", out var ktyProp));
        Assert.Equal("RSA", ktyProp.GetString());
    }

    [Fact]
    public void EllipticCurveJsonWebKey_DirectSerialization_IncludesKty()
    {
        var key = new EllipticCurveJsonWebKey
        {
            KeyId = EcKeyId,
            Curve = CurveP256,
            X = [0x11, 0x22],
            Y = [0x33, 0x44],
        };

        var json = JsonSerializer.Serialize(key, JsonOptions);
        var jsonDoc = JsonDocument.Parse(json);

        Assert.True(jsonDoc.RootElement.TryGetProperty("kty", out var ktyProp));
        Assert.Equal("EC", ktyProp.GetString());
    }

    [Fact]
    public void OctetJsonWebKey_DirectSerialization_IncludesKty()
    {
        var key = new OctetJsonWebKey
        {
            KeyId = OctKeyId,
            KeyValue = [0xAA, 0xBB, 0xCC],
        };

        var json = JsonSerializer.Serialize(key, JsonOptions);
        var jsonDoc = JsonDocument.Parse(json);

        Assert.True(jsonDoc.RootElement.TryGetProperty("kty", out var ktyProp));
        Assert.Equal("oct", ktyProp.GetString());
    }

    // RFC 7518 gives private members string values, so an absent one is omitted, never written as null,
    // whatever the caller's serializer options say.
    [Fact]
    public void RsaJsonWebKey_PublicOnly_OmitsNullMembers_RegardlessOfCallerOptions()
    {
        // Options that would otherwise write null members - the converter must override this for JWKs.
        var optionsWritingNulls = new JsonSerializerOptions { PropertyNamingPolicy = null };

        var publicOnly = new RsaJsonWebKey
        {
            KeyId = RsaKeyId,
            Usage = "sig",
            Algorithm = RsaAlgorithm,
            Exponent = [1, 0, 1],
            Modulus = [0xAB, 0xCD],
            // Private members are left null, as they are for an external, public-only key.
        };

        var json = JsonSerializer.Serialize<JsonWebKey>(publicOnly, optionsWritingNulls);
        var jsonDoc = JsonDocument.Parse(json);

        Assert.True(jsonDoc.RootElement.TryGetProperty("n", out _));
        Assert.True(jsonDoc.RootElement.TryGetProperty("e", out _));

        foreach (var absent in new[] { "d", "p", "q", "dp", "dq", "qi", "x5c", "x5t" })
            Assert.False(jsonDoc.RootElement.TryGetProperty(absent, out _), $"'{absent}' must be absent, not null");
    }

    // The converter answers only for the base type, so writing the subtype with host converters cannot recurse.
    [Fact]
    public void AKey_RoundTrips_WhenTheHostRegistersTheConverterItself()
    {
        var hostOptions = new JsonSerializerOptions { Converters = { new JsonWebKeyConverter() } };
        var key = new RsaJsonWebKey { KeyId = "abc", Exponent = [1, 0, 1], Modulus = [0xAB, 0xCD] };

        var json = JsonSerializer.Serialize<JsonWebKey>(key, hostOptions);
        var read = JsonSerializer.Deserialize<JsonWebKey>(json, hostOptions);

        var rsa = Assert.IsType<RsaJsonWebKey>(read);
        Assert.Equal("abc", rsa.KeyId);
        Assert.Equal(key.Modulus, rsa.Modulus);
    }

    // Chosen so base64 and base64url differ in every character class: "+/+/AQ==" and "-_-_AQ".
    private static readonly byte[] CertificateBytes = [0xfb, 0xff, 0xbf, 0x01];

    // RFC 7517 section 4.7 requires x5c in standard base64, not base64url.
    [Fact]
    public void Certificates_AreWrittenInStandardBase64()
    {
        var key = new RsaJsonWebKey { KeyId = "abc", Certificates = [CertificateBytes] };

        var json = JsonNode.Parse(JsonSerializer.Serialize<JsonWebKey>(key))!;

        var written = json["x5c"]![0]!.GetValue<string>();
        Assert.Equal(CertificateBytes, Convert.FromBase64String(written));
    }

    // The '+' is published unescaped, so a consumer comparing the text sees the RFC 7517 encoding.
    [Fact]
    public void Certificates_ArePublishedWithoutEscaping()
    {
        var key = new RsaJsonWebKey { KeyId = "abc", Certificates = [CertificateBytes] };

        var json = JsonSerializer.Serialize<JsonWebKey>(key);

        Assert.Contains("\"x5c\":[\"+/+/AQ==\"]", json);
    }

    [Fact]
    public void Certificates_InStandardBase64_AreRead()
    {
        var key = JsonSerializer.Deserialize<JsonWebKey>("""{"kty":"RSA","x5c":["+/+/AQ=="]}""");

        Assert.Equal(CertificateBytes, Assert.Single(key!.Certificates!));
    }

    // Stored chains may be in base64url, which is still read.
    [Fact]
    public void Certificates_InBase64Url_AreStillRead()
    {
        var key = JsonSerializer.Deserialize<JsonWebKey>("""{"kty":"RSA","x5c":["-_-_AQ"]}""");

        Assert.Equal(CertificateBytes, Assert.Single(key!.Certificates!));
    }
}
