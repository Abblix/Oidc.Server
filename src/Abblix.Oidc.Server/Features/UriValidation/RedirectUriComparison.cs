// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

namespace Abblix.Oidc.Server.Features.UriValidation;

/// <summary>
/// How one redirect URI is compared with another, at the authorization endpoint against the registered ones and at the
/// token endpoint against the one the authorization request named.
/// </summary>
/// <remarks>
/// RFC 9700 section 4.1.3: "the authorization server MUST ensure that the two URIs are equal; see Section 6.2.1 of
/// [RFC3986], Simple String Comparison", and RFC 6749 section 4.1.3 has the two values at the token endpoint
/// "identical". So the URIs are compared as written, character for character: two spellings RFC 3986 normalizes to one
/// URI (host case, a default port, an encoded unreserved character) are different redirect URIs.
/// </remarks>
internal static class RedirectUriComparison
{
    /// <summary>
    /// Whether two redirect URIs are written alike, or both absent.
    /// </summary>
    public static bool AreIdentical(Uri? first, Uri? second)
        => string.Equals(first?.OriginalString, second?.OriginalString, StringComparison.Ordinal);
}
