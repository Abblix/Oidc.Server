// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using Abblix.Jwt;
using Abblix.SecurityEvents.Abstractions;
using Abblix.SecurityEvents.Validation;
using Abblix.Utils;

namespace Abblix.SecurityEvents.Infrastructure;

/// <summary>
/// The out-of-the-box verifier: signature verification through the Abblix JWT core, with keys
/// from the issuer resolver.
/// </summary>
/// <remarks>
/// The core is asked for the signature - a signed token, verified against the issuer's keys - and
/// for the token types the caller accepts; the validation pipeline judges the type in its own step
/// and asks for none here. Issuer allowlisting, audience and freshness are pipeline steps, and
/// letting the core re-check them would report their failures in the wrong vocabulary from the
/// wrong place. An issuer the resolver yields no keys for is reported as a key miss rather than a
/// bad signature, because a refetch may heal the former and never the latter.
/// </remarks>
/// <param name="validator">The JWT core's validator.</param>
/// <param name="keyResolver">The receiver's key trust.</param>
/// <param name="allowedAlgorithms">What this deployment will accept a signature under. Stated rather
/// than inherited: without it the accepted set is whatever the validator happens to permit, which is a
/// policy nobody wrote and nobody can read off the configuration.</param>
public sealed class DefaultSecurityEventTokenVerifier(
    IJsonWebTokenValidator validator,
    IIssuerKeyResolver keyResolver,
    string[] allowedAlgorithms) : ISecurityEventTokenVerifier
{
    /// <inheritdoc />
    public async Task<Result<JsonWebToken, SecurityEventTokenValidationError>> VerifyAsync(
        string compactToken,
        TokenTypePolicy tokenTypes,
        string? keyId = null,
        CancellationToken cancellationToken = default)
    {
        // Buffered so an empty key set is told apart from a signature no key verified, as the error codes promise.
        var noKeysResolved = false;

        var parameters = new ValidationParameters
        {
            Options = ValidationOptions.RequireSignedTokens | ValidationOptions.ValidateIssuerSigningKey,
            TokenTypes = tokenTypes,
            AllowedSigningAlgorithms = allowedAlgorithms.ToHashSet(StringComparer.Ordinal),
            ResolveIssuerSigningKeys = ResolveBuffered,
        };

        var result = await validator.ValidateAsync(compactToken, parameters);

        return result.Match<Result<JsonWebToken, SecurityEventTokenValidationError>>(
            token => token,
            jwtError => Translate(jwtError, noKeysResolved));

        async IAsyncEnumerable<JsonWebKey> ResolveBuffered(string issuer)
        {
            var keys = new List<JsonWebKey>();
            await foreach (var key in keyResolver.ResolveSigningKeysAsync(issuer, keyId, cancellationToken))
            {
                keys.Add(key);
            }

            noKeysResolved = keys.Count == 0;

            foreach (var key in keys)
            {
                yield return key;
            }
        }
    }

    private static SecurityEventTokenValidationError Translate(JwtValidationError error, bool noKeysResolved)
    {
        var code = error.Error switch
        {
            JwtError.MalformedToken => SecurityEventTokenErrorCode.MalformedToken,

            // A structurally refused token is invalid_request, not invalid_key. Only 'crit' reaches here: check which
            // InvalidHeader producers a new option switches on (the jwk and JWE ones are off).
            JwtError.InvalidHeader => SecurityEventTokenErrorCode.MalformedToken,

            // A disallowed algorithm lands here as invalid_key (RFC 8935 section 2.4); InvalidAlgorithm also covers a
            // missing alg and unsigned tokens, which this seam cannot tell apart.
            JwtError.InvalidToken => Refused(noKeysResolved),
            JwtError.TokenAlreadyUsed => Refused(noKeysResolved),
            JwtError.TokenRevoked => Refused(noKeysResolved),
            JwtError.InvalidAlgorithm => Refused(noKeysResolved),
            JwtError.InvalidTokenType => SecurityEventTokenErrorCode.TokenConfusion,
            JwtError.InvalidSignature => Refused(noKeysResolved),

            _ => throw new ArgumentOutOfRangeException(nameof(error), error.Error, "A JWT error without a SET error code."),
        };

        return new SecurityEventTokenValidationError(code, error.ErrorDescription);
    }

    // A refused signature with no key resolved at all is a missing key, not a bad signature.
    private static SecurityEventTokenErrorCode Refused(bool noKeysResolved) =>
        noKeysResolved ? SecurityEventTokenErrorCode.KeyNotFound : SecurityEventTokenErrorCode.SignatureInvalid;
}
