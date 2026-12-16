// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Security.Cryptography;
using System.Text.Json;

namespace Abblix.Jwt.Azure.UnitTests;

internal static class AzureResponses
{
    public static string Base64Url(byte[] bytes)
        => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    // The shape KeyClient.GetKey and the crypto client's just-in-time key download expect.
    public static string KeyBundle(Uri vaultUri, string keyName, RSAParameters publicKey)
        => JsonSerializer.Serialize(new
        {
            key = new
            {
                kid = $"{vaultUri}keys/{keyName}/v1",
                kty = "RSA",
                key_ops = new[] { "sign", "verify", "encrypt", "decrypt", "wrapKey", "unwrapKey" },
                n = Base64Url(publicKey.Modulus!),
                e = Base64Url(publicKey.Exponent!),
            },
            attributes = new { enabled = true },
        });

    public static string EcKeyBundle(Uri vaultUri, string keyName, ECParameters publicKey, string curve = "P-256")
        => JsonSerializer.Serialize(new
        {
            key = new
            {
                kid = $"{vaultUri}keys/{keyName}/v1",
                kty = "EC",
                crv = curve,
                key_ops = new[] { "sign", "verify" },
                x = Base64Url(publicKey.Q.X!),
                y = Base64Url(publicKey.Q.Y!),
            },
            attributes = new { enabled = true },
        });

    // Sign and decrypt results share this shape.
    public static string CryptoResult(Uri vaultUri, string keyName, byte[] value)
        => JsonSerializer.Serialize(new { kid = $"{vaultUri}keys/{keyName}/v1", value = Base64Url(value) });

    // The page shape KeyClient.GetPropertiesOfKeyVersions reads; creation times are Unix seconds.
    public static string KeyVersionsList(Uri vaultUri, string keyName, params (string Version, long CreatedUnix)[] versions)
        => KeyVersionsList(
            vaultUri, keyName, versions.Select(v => (v.Version, (long?)v.CreatedUnix, true)).ToArray());

    public static string KeyVersionsList(
        Uri vaultUri, string keyName, params (string Version, long? CreatedUnix, bool Enabled)[] versions)
        => JsonSerializer.Serialize(new
        {
            value = versions.Select(version => new
            {
                kid = $"{vaultUri}keys/{keyName}/{version.Version}",

                // A vault that reports no creation time omits the member; sending null is not the same shape.
                attributes = version.CreatedUnix is { } created
                    ? new Dictionary<string, object> { ["enabled"] = version.Enabled, ["created"] = created }
                    : new Dictionary<string, object> { ["enabled"] = version.Enabled },
            }).ToArray(),
            nextLink = (string?)null,
        });
}