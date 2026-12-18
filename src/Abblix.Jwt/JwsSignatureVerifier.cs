// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using Abblix.Utils;
using Microsoft.Extensions.Logging;

namespace Abblix.Jwt;

/// <summary>
/// The verifying side of <see cref="JsonWebTokenSigner"/>: selects the candidate keys a token names and checks its
/// signature under them.
/// </summary>
/// <param name="logger">Records signature-verification outcomes as structured events. The caller-facing <see cref="JwtValidationError"/> carries a human-readable description, but
/// FAPI 2.0 audit-logging requires a granular event-type on every key-resolution failure
/// (kid mismatch vs. empty issuer JWKS) so a SOC operator can tell a key-rotation incident
/// from a misconfigured issuer without parsing free-form text.</param>
/// <param name="signatureCheck">Checks the signature under one candidate key.</param>
internal sealed partial class JwsSignatureVerifier(
    ILogger<JwsSignatureVerifier> logger,
    KeyedSignatureCheck signatureCheck)
{
    /// <summary>
    /// Validates the signature of a signed JWT using already-parsed header and payload.
    /// </summary>
    public async Task<JwtValidationError?> ValidateAsync(
        string[] jwt,
        JsonWebTokenHeader header,
        IAsyncEnumerable<JsonWebKey> signingKeys,
        CancellationToken cancellationToken = default)
    {
        // Per RFC 7515 Section 4.1.1, 'alg' parameter in JWT header is REQUIRED
        var algorithm = header.Algorithm;
        if (algorithm == null)
            return new JwtValidationError(JwtError.InvalidAlgorithm, "Missing algorithm in JWT header");

        // Materialized to tell 'issuer returned no keys' (configuration) from 'none survived the alg and kid filters'
        // (rotation or a stale JWKS); JWKS sets are small.
        var allKeys = await signingKeys.ToArrayAsync(cancellationToken);

        var keyId = header.KeyId;
        if (allKeys.Length == 0)
        {
            LogNoSigningKeys(algorithm, keyId);
            return new JwtValidationError(
                JwtError.InvalidToken,
                "No signing keys configured for issuer (RFC 7515 section 6: cannot verify signature without keys)");
        }

        // RFC 8725 section 3.1: each key is used with exactly one algorithm; a key declaring no 'alg' stays a
        // candidate (RFC 7517 section 4.4 makes it optional). 'kid' selects the key (RFC 7515 section 4.1.4).
        var candidates = allKeys
            .Where(key =>
                (key.Algorithm == null || key.Algorithm == algorithm) &&
                (!keyId.HasValue() || string.Equals(key.KeyId, keyId, StringComparison.Ordinal)))
            .ToArray();

        if (candidates.Length == 0)
        {
            LogNoMatchingKey(algorithm, keyId, allKeys.Length);

            // The key count goes to the log only: this text reaches whoever presented the token (client registration
            // returns it for a refused software_statement), so it does not vary with the keys the server holds.
            return new JwtValidationError(
                JwtError.InvalidToken,
                keyId.HasValue()
                    ? $"No signing key matched header constraints: kid='{keyId}', alg='{algorithm}'"
                    : $"No signing key matched header constraints: alg='{algorithm}'");
        }

        // Invalid base64 in the signature means an invalid token
        if (!JwsSigningInput.TryRead(jwt, out var signingInput, out var signature))
            return new JwtValidationError(JwtError.MalformedToken, "Invalid signature encoding");

        if (!candidates.Any(key => signatureCheck.Verify(key, algorithm, signingInput, signature)))
        {
            // Said here, the last place holding the keys: an undersized key reads downstream as a signature mismatch,
            // e.g. every token signed by a retired short key after a rotation.
            foreach (var (key, bits, floor) in SigningKeyFloor.UndersizedKeys(candidates, algorithm))
            {
                LogKeyBelowTheFloor(algorithm, key.KeyId, bits, floor);
            }

            return new JwtValidationError(JwtError.InvalidSignature, "Invalid signature");
        }

        return null;

    }
}
