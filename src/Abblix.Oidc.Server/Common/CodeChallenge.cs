// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Buffers;

namespace Abblix.Oidc.Server.Common;

/// <summary>
/// The PKCE code challenge (RFC 7636) a client sends with its authorization request.
/// </summary>
internal static class CodeChallenge
{
    /// <summary>
    /// Whether <paramref name="value"/> has the syntax of RFC 7636 section 4.2: "code-challenge = 43*128unreserved",
    /// where "unreserved = ALPHA / DIGIT / "-" / "." / "_" / "~"".
    /// </summary>
    /// <param name="value">A code challenge as sent.</param>
    public static bool IsWellFormed(string value)
        => value.Length is >= MinLength and <= MaxLength && !value.AsSpan().ContainsAnyExcept(Unreserved);

    private const int MinLength = 43;
    private const int MaxLength = 128;

    private static readonly SearchValues<char> Unreserved =
        SearchValues.Create("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~");
}
