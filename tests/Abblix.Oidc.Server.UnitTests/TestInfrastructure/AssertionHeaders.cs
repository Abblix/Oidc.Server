// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Buffers.Text;
using System.Text;
using System.Text.Json.Nodes;
using Abblix.Jwt;

namespace Abblix.Oidc.Server.UnitTests.TestInfrastructure;

// Shaped only as far as an authenticator reads an assertion before validating it: the header algorithm and JWE-ness
public static class AssertionHeaders
{
    public const string Unreadable = "unreadable";

    public const string Encrypted = "encrypted";

    public static string Assertion(string form) => form switch
    {
        Unreadable => "not-base64!.payload.signature",
        // A JWE header names how the content key is managed, here as no signature algorithm of either method
        Encrypted => $"{Header(EncryptionAlgorithms.KeyManagement.RsaOaep)}.key.iv.ciphertext.tag",
        _ => $"{Header(form)}.payload.signature",
    };

    private static string Header(string algorithm)
        => Base64Url.EncodeToString(Encoding.UTF8.GetBytes(
            new JsonObject { [JwtClaimTypes.Algorithm] = algorithm }.ToJsonString()));
}
