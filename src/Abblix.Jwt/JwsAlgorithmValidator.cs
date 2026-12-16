// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using Abblix.Utils;

namespace Abblix.Jwt;

/// <summary>
/// The link of the JWS validation chain that decides whether the token's <c>alg</c> may be used at all, before any
/// signature is checked under it.
/// </summary>
internal sealed class JwsAlgorithmValidator(SigningAlgorithmsProvider signingAlgorithms)
{
    private readonly IReadOnlySet<string> _registeredAlgorithms =
        signingAlgorithms.Algorithms.ToHashSet(StringComparer.Ordinal);

    /// <summary>
    /// Refuses an <c>alg</c> that is missing, outside the registered taxonomy, unsigned where signatures are
    /// required, or outside the caller's allowlist. Returns the token unchanged otherwise.
    /// </summary>
    public Result<JsonWebToken, JwtValidationError> Validate(
        JsonWebToken token,
        ValidationParameters parameters)
    {
        // Per RFC 7515 Section 4.1.1, 'alg' parameter is REQUIRED
        var algorithm = token.Header.Algorithm;
        if (algorithm == null)
            return new JwtValidationError(JwtError.InvalidAlgorithm, "Missing algorithm in JWT header");

        // Without this gate an unknown alg (a byte-variant 'None') reaches verification and reads as InvalidSignature,
        // though the cryptographic check never ran.
        if (!SigningAlgorithms.Known.Contains(algorithm))
        {
            return new JwtValidationError(
                JwtError.InvalidAlgorithm,
                $"Unknown signing algorithm '{algorithm}' (RFC 7515 section 5.3 byte-exact comparison).");
        }

        // Ahead of the allowlist: an unsigned token is refused for BEING unsigned, not as missing from a list it never
        // appears in, which would invite widening the list.
        if (algorithm == SigningAlgorithms.None
            && parameters.Options.HasFlag(ValidationOptions.RequireSignedTokens))
        {
            return new JwtValidationError(JwtError.InvalidAlgorithm, "Unsigned tokens are not allowed");
        }

        if (!_registeredAlgorithms.Contains(algorithm))
            return new JwtValidationError(JwtError.InvalidAlgorithm, $"Signing algorithm '{algorithm}' is disabled.");

        // Named here, the only place the cause is known: JwtError.InvalidAlgorithm also covers a missing or unknown alg
        // and an unsigned token, so a caller cannot tell them apart.
        if (parameters.AllowedSigningAlgorithms is { Count: > 0 } whitelist
            && !whitelist.Contains(algorithm, StringComparer.Ordinal))
        {
            return new JwtValidationError(
                JwtError.InvalidAlgorithm,
                $"Algorithm '{algorithm}' is not in the allowed signing algorithms, which are "
                + $"{string.Join(", ", whitelist.Order(StringComparer.Ordinal))}.");
        }

        return token;
    }
}
