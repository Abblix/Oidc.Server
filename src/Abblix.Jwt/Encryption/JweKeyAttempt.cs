// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using Abblix.Utils;

namespace Abblix.Jwt.Encryption;

/// <summary>
/// One candidate key's attempt at an inbound JWE: recover the Content Encryption Key with it, then open the content.
/// </summary>
/// <param name="contentKeyDecryptor">The key-recovery seam: it recovers the CEK in process for a key that carries its
/// private/secret material, or via an external key custodian for a public-only one. Only decryption routes
/// local-vs-custodian; encryption stays entirely in process and does not pass through this seam.</param>
internal sealed class JweKeyAttempt(IContentKeyDecryptor contentKeyDecryptor)
{
    /// <summary>
    /// Opens <paramref name="envelope"/> with <paramref name="key"/>.
    /// </summary>
    /// <returns>The plaintext, or null when this key does not open the token, whatever the reason.</returns>
    public async Task<byte[]?> TryOpenAsync(
        JweEnvelope envelope,
        IContentEncryptionAlgorithm contentDecryptor,
        JsonWebKey key,
        CancellationToken cancellationToken)
    {
        var encryptedKey = envelope.Parts[1];
        var iv = envelope.Parts[2];
        var ciphertext = envelope.Parts[3];
        var authTag = envelope.Parts[4];
        var aad = JweCompactSerialization.AdditionalAuthenticatedData(envelope.EncodedHeader);

        // Returns null on any decryption failure, in process or via the custodian; the mitigation below makes it
        // uniform.

        // RFC 7516 section 11.5: on failure or a wrong-length CEK, run the AEAD step with a random CEK of the right
        // size, so no oracle tells valid padding from invalid; this is what makes RSA1_5 safe to support.
        var contentEncryptionKey = await contentKeyDecryptor.DecryptKeyAsync(
            envelope.Header, key, envelope.Algorithm, encryptedKey, cancellationToken);
        if (contentEncryptionKey == null || contentEncryptionKey.Length != contentDecryptor.KeySizeInBytes)
            contentEncryptionKey = CryptoRandom.GetRandomBytes(contentDecryptor.KeySizeInBytes);

        // Byte-oriented result: a JWS-wrapping caller (the validator) does the UTF-8 decode.
        return contentDecryptor.TryDecrypt(
            contentEncryptionKey,
            new EncryptedData(iv, ciphertext, authTag),
            aad,
            out var plaintext)
            ? plaintext
            : null;
    }
}
