// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Abblix.Jwt;

namespace Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;

// One instance holds one proof-of-possession key, reused across a flow, as RFC 9449 binds the token to it
public sealed class DPoPProofGenerator : IDisposable
{
    private readonly ECDsa _ecdsa;
    private readonly TimeProvider _timeProvider;
    private readonly string _algorithm;
    private readonly HashAlgorithmName _hash;

    // ES384 is for a scenario needing an algorithm RFC 9449 admits and a FAPI profile does not.
    public DPoPProofGenerator(TimeProvider? timeProvider = null, string algorithm = SigningAlgorithms.ES256)
    {
        _timeProvider = timeProvider ?? TimeProvider.System;
        _algorithm = algorithm;
        (var curve, _hash) = algorithm switch
        {
            SigningAlgorithms.ES256 => (ECCurve.NamedCurves.nistP256, HashAlgorithmName.SHA256),
            SigningAlgorithms.ES384 => (ECCurve.NamedCurves.nistP384, HashAlgorithmName.SHA384),
            _ => throw new ArgumentOutOfRangeException(nameof(algorithm), algorithm, null),
        };

        _ecdsa = ECDsa.Create(curve);
        var publicParams = _ecdsa.ExportParameters(includePrivateParameters: false);
        PublicJwk = new EllipticCurveJsonWebKey
        {
            Algorithm = algorithm,
            Usage = PublicKeyUsages.Signature,
        }.Apply(publicParams);
    }

    public EllipticCurveJsonWebKey PublicJwk { get; }

    public string Thumbprint => PublicJwk.ComputeJwkThumbprintBase64Url();

    // Each call mints a fresh jti, so presenting one returned string twice is a replay.
    // accessToken adds the ath claim RFC 9449 section 4.2 requires at a protected resource.
    public string BuildProof(
        string httpMethod,
        Uri requestUri,
        string? accessToken = null,
        string? nonce = null)
    {
        var header = new JsonObject
        {
            ["typ"] = JsonWebTokenTypes.DPoPProof,
            ["alg"] = _algorithm,
            [JwtClaimTypes.JsonWebKeyHeader] = JsonSerializer.SerializeToNode(PublicJwk),
        };

        var payload = new JsonObject
        {
            [IanaClaimTypes.Htm] = httpMethod,
            [IanaClaimTypes.Htu] = requestUri.AbsoluteUri,
            [JwtClaimTypes.JwtId] = Guid.NewGuid().ToString("N"),
            [JwtClaimTypes.IssuedAt] = _timeProvider.GetUtcNow().ToUnixTimeSeconds(),
        };

        if (accessToken is not null)
        {
            payload[IanaClaimTypes.Ath] =
                Base64Url.EncodeToString(SHA256.HashData(Encoding.ASCII.GetBytes(accessToken)));
        }

        if (nonce is not null)
            payload[IanaClaimTypes.Nonce] = nonce;

        var headerB64 = Base64Url.EncodeToString(Encoding.UTF8.GetBytes(header.ToJsonString()));
        var payloadB64 = Base64Url.EncodeToString(Encoding.UTF8.GetBytes(payload.ToJsonString()));
        var signingInput = $"{headerB64}.{payloadB64}";

        var signature = _ecdsa.SignData(
            Encoding.UTF8.GetBytes(signingInput),
            _hash,
            DSASignatureFormat.IeeeP1363FixedFieldConcatenation);

        return $"{signingInput}.{Base64Url.EncodeToString(signature)}";
    }

    public void Dispose() => _ecdsa.Dispose();
}
