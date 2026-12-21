// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Text;

namespace Abblix.Jwt;

/// <summary>
/// Issues a token as a JWS, and as a Nested JWT (RFC 7519 section 11.2) when it is also encrypted: signed first,
/// then the signed token encrypted as the plaintext of a JWE.
/// </summary>
/// <param name="signer">Signs the token.</param>
/// <param name="encryptor">Encrypts the signed token.</param>
internal sealed class NestedJwtIssuer(IJsonWebTokenSigner signer, IJsonWebTokenEncryptor encryptor)
{
    /// <summary>Signs <paramref name="token"/>, and encrypts the result when an encryption key is given.</summary>
    /// <param name="token">The token to issue.</param>
    /// <param name="signingKey">The signing key, or <c>null</c> for an unsigned token.</param>
    /// <param name="encryptionKey">The recipient's key, or <c>null</c> to issue the JWS as it is.</param>
    /// <param name="keyEncryptionAlgorithm">The JWE key management algorithm.</param>
    /// <param name="contentEncryptionAlgorithm">The JWE content encryption algorithm.</param>
    public async Task<string> IssueAsync(
        JsonWebToken token,
        JsonWebKey? signingKey,
        JsonWebKey? encryptionKey,
        string keyEncryptionAlgorithm,
        string contentEncryptionAlgorithm)
    {
        var jwtString = await signer.SignAsync(token, signingKey, CancellationToken.None);

        if (encryptionKey != null)
        {
            // RFC 7519 section 5.2: in nested signing or encryption "cty" MUST be present, with the value "JWT".
            jwtString = await encryptor.EncryptAsync(
                Encoding.UTF8.GetBytes(jwtString),
                encryptionKey,
                token.Header.Type,
                JsonWebTokenTypes.Jwt,
                keyEncryptionAlgorithm,
                contentEncryptionAlgorithm,
                CancellationToken.None);
        }

        return jwtString;
    }

    /// <summary>
    /// Encrypts <paramref name="token"/> without signing it: RFC 7519 section 3 has the JWE "with the JWT Claims Set
    /// being the plaintext encrypted by the JWE", and section 5.2 cty JWT only for a nested JWT, so it carries none.
    /// </summary>
    public Task<string> EncryptClaimsAsync(
        JsonWebToken token,
        JsonWebKey encryptionKey,
        string keyEncryptionAlgorithm,
        string contentEncryptionAlgorithm)
        => encryptor.EncryptAsync(
            Encoding.UTF8.GetBytes(token.Payload.Json.ToJsonString()),
            encryptionKey,
            token.Header.Type,
            contentType: null,
            keyEncryptionAlgorithm,
            contentEncryptionAlgorithm,
            CancellationToken.None);
}
