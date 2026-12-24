// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Security.Cryptography;
using System.Text;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Utils;
using static Abblix.Jwt.EncryptionAlgorithms;

namespace Abblix.Oidc.Server.Features.Tokens.Formatters;

/// <summary>
/// Chooses the key a JWT is encrypted to under the algorithms its client registered (OpenID Connect Core 1.0
/// section 10.2): one the client publishes, or for a symmetric algorithm one derived from the client secret.
/// </summary>
internal static class ClientEncryptionKey
{
    private const int BitsPerByte = 8;
    private const int Aes128KeySize = 128 / BitsPerByte;
    private const int Aes192KeySize = 192 / BitsPerByte;
    private const int Aes256KeySize = 256 / BitsPerByte;
    private const int AesCbcHmacKeyParts = 2;

    /// <summary>
    /// Whether <paramref name="key"/> can be encrypted to under the algorithms: it declares the key management
    /// algorithm or none (RFC 7517 section 4.4), and its material is of the kind the algorithm takes.
    /// </summary>
    /// <param name="key">A key the client publishes.</param>
    /// <param name="keyManagementAlgorithm">The JWE <c>alg</c>.</param>
    /// <param name="contentEncryptionAlgorithm">The JWE <c>enc</c>.</param>
    public static bool Fits(JsonWebKey key, string keyManagementAlgorithm, string contentEncryptionAlgorithm)
    {
        if (key.Algorithm is { } declared && declared != keyManagementAlgorithm)
            return false;

        switch (keyManagementAlgorithm)
        {
            case KeyManagement.Rsa1_5:
            case KeyManagement.RsaOaep:
            case KeyManagement.RsaOaep256:
                return key is RsaJsonWebKey;

            case KeyManagement.EcdhEs:
            case KeyManagement.EcdhEsAes128KW:
            case KeyManagement.EcdhEsAes192KW:
            case KeyManagement.EcdhEsAes256KW:
                return key is EllipticCurveJsonWebKey;

            case KeyManagement.Pbes2HmacSha256Aes128KW:
            case KeyManagement.Pbes2HmacSha384Aes192KW:
            case KeyManagement.Pbes2HmacSha512Aes256KW:
                return key is OctetJsonWebKey { KeyValue.Length: > 0 };

            default:
                // An algorithm the host registered itself is not known here, so its key is taken as declared
                return SizeInBytes(keyManagementAlgorithm, contentEncryptionAlgorithm) is not { } size ||
                       key is OctetJsonWebKey { KeyValue: { } value } && value.Length == size;
        }
    }

    /// <summary>
    /// The key derived from the client secret for a symmetric algorithm: "the left truncated bits" of the SHA-2 hash
    /// of its UTF-8 octets. Null for another algorithm, for a public client, which section 10.2 excludes, and where no
    /// unexpired secret is held by its value. Of several secrets, the one expiring last.
    /// </summary>
    /// <param name="clientInfo">The client.</param>
    /// <param name="keyManagementAlgorithm">The JWE <c>alg</c>.</param>
    /// <param name="contentEncryptionAlgorithm">The JWE <c>enc</c>.</param>
    /// <param name="now">The time a secret's expiry is judged against.</param>
    public static OctetJsonWebKey? FromSecret(
        ClientInfo clientInfo,
        string keyManagementAlgorithm,
        string contentEncryptionAlgorithm,
        DateTimeOffset now)
    {
        if (clientInfo.ClientType == ClientType.Public ||
            SizeInBytes(keyManagementAlgorithm, contentEncryptionAlgorithm) is not { } size)
        {
            return null;
        }

        var secret = (clientInfo.ClientSecrets ?? [])
            .Where(secret => secret.Value.HasValue() && !(secret.ExpiresAt < now))
            .MaxBy(secret => secret.ExpiresAt ?? DateTimeOffset.MaxValue);

        if (secret is not { Value: { } value })
            return null;

        var octets = Encoding.UTF8.GetBytes(value);
        var hash = size switch
        {
            <= SHA256.HashSizeInBytes => SHA256.HashData(octets),
            <= SHA384.HashSizeInBytes => SHA384.HashData(octets),
            _ => SHA512.HashData(octets),
        };

        return new OctetJsonWebKey { Algorithm = keyManagementAlgorithm, KeyValue = hash[..size] };
    }

    /// <summary>
    /// The length of the symmetric key an algorithm takes, or null for one that takes none of a fixed length. Under
    /// <c>dir</c> the key is the content encryption key itself.
    /// </summary>
    private static int? SizeInBytes(string keyManagementAlgorithm, string contentEncryptionAlgorithm)
        => keyManagementAlgorithm switch
        {
            KeyManagement.Aes128KW or KeyManagement.Aes128Gcmkw => Aes128KeySize,
            KeyManagement.Aes192KW or KeyManagement.Aes192Gcmkw => Aes192KeySize,
            KeyManagement.Aes256KW or KeyManagement.Aes256Gcmkw => Aes256KeySize,
            KeyManagement.Dir => contentEncryptionAlgorithm switch
            {
                ContentEncryption.Aes128Gcm => Aes128KeySize,
                ContentEncryption.Aes192Gcm => Aes192KeySize,
                ContentEncryption.Aes256Gcm => Aes256KeySize,

                // RFC 7518 section 5.2.2.1: a MAC key and an encryption key of one length
                ContentEncryption.Aes128CbcHmacSha256 => AesCbcHmacKeyParts * Aes128KeySize,
                ContentEncryption.Aes192CbcHmacSha384 => AesCbcHmacKeyParts * Aes192KeySize,
                ContentEncryption.Aes256CbcHmacSha512 => AesCbcHmacKeyParts * Aes256KeySize,
                _ => null,
            },
            _ => null,
        };
}
