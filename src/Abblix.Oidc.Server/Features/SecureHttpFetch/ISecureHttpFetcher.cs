// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common;
using Abblix.Utils;

namespace Abblix.Oidc.Server.Features.SecureHttpFetch;

/// <summary>
/// Defines a contract for securely fetching content from external URIs with SSRF protection.
/// </summary>
public interface ISecureHttpFetcher
{
    /// <summary>
    /// Fetches content from a URI with SSRF protection.
    /// For JSON content, deserializes to the specified type.
    /// For raw content like JWT strings, use string as the type parameter.
    /// </summary>
    /// <typeparam name="T">The type to deserialize the response to. Use string for raw text content.</typeparam>
    /// <param name="uri">The URI to fetch content from.</param>
    /// <returns>
    /// A Result containing either the deserialized content or an OidcError if the fetch operation fails.
    /// </returns>
    Task<Result<T, OidcError>> FetchAsync<T>(Uri uri);

    /// <summary>
    /// Fetches content from a URI as <see cref="FetchAsync{T}(Uri)"/> does or, when asked to refetch, past any copy
    /// held of it.
    /// </summary>
    /// <typeparam name="T">The type to deserialize the response to. Use string for raw text content.</typeparam>
    /// <param name="uri">The URI to fetch content from.</param>
    /// <param name="refetch">Whether to fetch the URI again past any copy held of it, as when a key set held no key a
    /// token names. A fetcher holding no copy fetches either way; one that holds copies refetches a URI at most once
    /// per <see cref="SecureHttpFetchOptions.RefetchInterval"/>, serving its last refetch in between, or the copy it
    /// holds when that refetch failed.</param>
    /// <returns>
    /// A Result containing either the deserialized content or an OidcError if the fetch operation fails.
    /// </returns>
    /// <remarks>
    /// A fetcher that does not implement this overload answers as <see cref="FetchAsync{T}(Uri)"/> does.
    /// </remarks>
    Task<Result<T, OidcError>> FetchAsync<T>(Uri uri, bool refetch) => FetchAsync<T>(uri);
}
