// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Security.Cryptography;
using System.Text;

namespace Abblix.Oidc.Server.Features.Storages;

/// <summary>
/// The value that stands for a credential in the name of a stored entry.
/// </summary>
internal static class CredentialDigest
{
    /// <summary>
    /// The SHA-256 of the credential in lower-case hexadecimal, the same on every node.
    /// </summary>
    /// <param name="credential">The credential the entry is stored under.</param>
    public static string Of(string credential)
        => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(credential)));
}
