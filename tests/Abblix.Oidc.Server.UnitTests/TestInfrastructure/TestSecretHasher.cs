// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Security.Cryptography;
using System.Text;

namespace Abblix.Oidc.Server.UnitTests.TestInfrastructure;

// UTF-8 and SHA-512, as the production HashService hashes a secret
public static class TestSecretHasher
{
    public static byte[] HashSecret(string secret)
    {
        var encodedSecret = Encoding.UTF8.GetBytes(secret);
        return SHA512.HashData(encodedSecret);
    }
}
