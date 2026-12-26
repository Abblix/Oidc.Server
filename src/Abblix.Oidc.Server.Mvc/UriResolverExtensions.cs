// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

namespace Abblix.Oidc.Server.Mvc;

/// <summary>
/// Extends <see cref="IUriResolver"/> with the addresses of the host's own pages.
/// </summary>
internal static class UriResolverExtensions
{
    /// <summary>The page as it is where its address is absolute, and resolved to an absolute address otherwise.</summary>
    /// <param name="uriResolver">Resolves the relative address.</param>
    /// <param name="page">The address of the page.</param>
    public static Uri ResolvePage(this IUriResolver uriResolver, Uri page)
        => page.IsAbsoluteUri ? page : uriResolver.Content(page.OriginalString);
}
