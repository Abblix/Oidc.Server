// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Buffers.Text;
using System.Collections.Frozen;
using System.Security.Cryptography;
using System.Text;

namespace Abblix.Jwt;

/// <summary>
/// Computes the detached-signature hashes an ID Token carries for values delivered beside it:
/// <c>at_hash</c> for an access token, <c>c_hash</c> for an authorization code and <c>s_hash</c> for a state.
/// </summary>
/// <remarks>
/// OpenID Connect Core 1.0 gives one recipe for all of them, in section 3.2.2.9 for <c>at_hash</c> and
/// section 3.3.2.10 for <c>c_hash</c>: hash the ASCII octets of the value with the algorithm JWA pairs
/// with the <c>alg</c> of the ID Token's own JOSE header, take the left-most half of the digest, and
/// base64url-encode it. FAPI 1.0 Part 2 section 5.1.1 defines <c>s_hash</c> by the same recipe.
/// The point of the construction is to bind the ID Token to the value: an attacker who swaps the code
/// or the access token for one of their own is caught, because the signed ID Token still carries the
/// hash of the original. Which is why the issuing and the verifying side must compute it identically -
/// they live in different packages, and this is the single place both take it from.
/// </remarks>
public static class HashCalculator
{
    /// <summary>
    /// The digest each JWS algorithm pairs with, keyed by <c>alg</c>.
    /// </summary>
    private static readonly FrozenDictionary<string, Func<byte[], byte[]>> DigestsByAlgorithm =
        new Dictionary<string, Func<byte[], byte[]>>
        {
            [SigningAlgorithms.RS256] = SHA256.HashData,
            [SigningAlgorithms.PS256] = SHA256.HashData,
            [SigningAlgorithms.ES256] = SHA256.HashData,
            [SigningAlgorithms.HS256] = SHA256.HashData,

            [SigningAlgorithms.RS384] = SHA384.HashData,
            [SigningAlgorithms.PS384] = SHA384.HashData,
            [SigningAlgorithms.ES384] = SHA384.HashData,
            [SigningAlgorithms.HS384] = SHA384.HashData,

            [SigningAlgorithms.RS512] = SHA512.HashData,
            [SigningAlgorithms.PS512] = SHA512.HashData,
            [SigningAlgorithms.ES512] = SHA512.HashData,
            [SigningAlgorithms.HS512] = SHA512.HashData,

            // OpenID Connect Token Hash Algorithm Implementer's Guide, draft 00, section 2.
            [SigningAlgorithms.MLDsa44] = MlDsaDigest,
            [SigningAlgorithms.MLDsa65] = MlDsaDigest,
            [SigningAlgorithms.MLDsa87] = MlDsaDigest,
        }.ToFrozenDictionary(StringComparer.Ordinal);

    private static byte[] MlDsaDigest(byte[] input) => Shake256.HashData(input, 64);

    /// <summary>
    /// Returns the base64url-encoded left-most half of <paramref name="value"/>'s digest, or
    /// <see langword="null"/> when <paramref name="signingAlgorithm"/> has no hash paired with it.
    /// </summary>
    /// <param name="signingAlgorithm">The <c>alg</c> from the ID Token's JOSE header.</param>
    /// <param name="value">The access token, authorization code or state to bind.</param>
    /// <remarks>
    /// The RFC 7518 algorithms name their digest size: RS256, PS256, ES256 and HS256 all pair with SHA-256, and
    /// so on up. ES512 is the one that looks irregular and is not - it signs with SHA-512, matching its
    /// name rather than its P-521 curve.
    /// A null result is a real answer, not a failure to compute: <c>none</c> has no digest, and neither
    /// does an algorithm this library does not recognize. The two sides then part ways, which is why
    /// the decision is left here to the caller - an issuer omits the claim, while a client MUST refuse
    /// to treat the binding as satisfied, since "no hash was computable" and "the hash matched" would
    /// otherwise look the same to it.
    /// </remarks>
    public static string? Compute(string signingAlgorithm, string value)
    {
        var digest = ComputeDigest(signingAlgorithm, value);
        return digest is null
            ? null
            : Base64Url.EncodeToString(digest.AsSpan(0, digest.Length >> 1));
    }

    private static byte[]? ComputeDigest(string signingAlgorithm, string value)
    {
        if (!DigestsByAlgorithm.TryGetValue(signingAlgorithm, out var hashData))
            return null;

        // ASCII, not UTF-8: section 3.2.2.9 says "the ASCII representation" of the value, and every
        // value this binds - an access token, a code, a state - is drawn from an ASCII alphabet.
        return hashData(Encoding.ASCII.GetBytes(value));
    }
}
