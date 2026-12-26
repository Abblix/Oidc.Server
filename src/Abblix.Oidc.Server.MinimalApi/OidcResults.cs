// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.AspNetCore.Formatters;
using Abblix.Oidc.Server.MinimalApi.Formatters;
using Abblix.Oidc.Server.Common;
using Microsoft.AspNetCore.Http;

namespace Abblix.Oidc.Server.MinimalApi;

/// <summary>
/// Turns an OAuth/OIDC error into an <see cref="IResult"/> and decorates results with headers, mirroring the MVC
/// integration's <c>ActionResultExtensions</c> so both adapters emit identical HTTP error shapes.
/// </summary>
public static class OidcResults
{
    /// <summary>
    /// Formats an <see cref="OidcError"/> as an HTTP error response per RFC 6750 section 3 / RFC 6749 section 5.2:
    /// <c>invalid_token</c> returns 401 with a <c>WWW-Authenticate</c> Bearer challenge and no body;
    /// <c>insufficient_scope</c> returns 403 with the header; <c>invalid_client</c> returns 401 with a Basic challenge
    /// where one is owed (OAuth 2.1 section 3.2.4), and the fallback status without one otherwise, and the JSON error
    /// body; <c>invalid_request</c> returns 400 with the JSON body whatever the fallback, a
    /// <see cref="BearerRequestError"/> with a Bearer challenge carrying it too; everything else uses the fallback
    /// status code with a JSON body.
    /// </summary>
    public static IResult Format(this OidcError error, int fallbackStatusCode, string? realm = null)
        => HttpResultFactory.Instance.Format(error, fallbackStatusCode, realm);

    /// <summary>
    /// Formats an <see cref="OidcError"/> as an HTTP error response that advertises the DPoP scheme (RFC 9449 section 7.1) on
    /// the <c>WWW-Authenticate</c> header, optionally alongside Bearer. <see cref="UseDPoPNonceError"/> additionally
    /// emits the <c>DPoP-Nonce</c> header so the client can echo the freshly issued nonce on retry.
    /// </summary>
    public static IResult Format(
        this OidcError error,
        int fallbackStatusCode,
        string? realm,
        IEnumerable<string> dpopAlgs,
        bool advertiseBearer)
        => HttpResultFactory.Instance.Format(error, fallbackStatusCode, realm, dpopAlgs, advertiseBearer);

    /// <summary>Decorates a result to set a response header before the inner result executes.</summary>
    public static IResult WithHeader(this IResult inner, string name, string value)
        => HttpResultFactory.Instance.WithHeader(inner, name, value);

    /// <summary>Decorates a result to append each value as a separate header line under the same name.</summary>
    public static IResult WithHeader(this IResult inner, string name, IEnumerable<string> values)
        => HttpResultFactory.Instance.WithAppendHeader(inner, name, values);

    /// <summary>
    /// Decorates a self-rendered HTML result (the form_post auto-submit page) with the anti-framing headers so it
    /// can never be embedded in another origin's frame (clickjacking defense, RFC 9700 Section 4.16). The check_session
    /// page cannot use this path: its CSP carries a per-request nonce generated inside the result, so it sets the
    /// header itself.
    /// </summary>
    public static IResult WithAntiFramingHeaders(this IResult inner)
        => HttpResultFactory.Instance.WithAntiFramingHeaders(inner);

    /// <summary>Decorates a result to append a cookie to the response before the inner result executes.</summary>
    public static IResult WithAppendCookie(
        this IResult inner, string name, string value, Microsoft.AspNetCore.Http.CookieOptions options)
        => HttpResultFactory.Instance.WithAppendCookie(inner, name, value, options);

    /// <summary>Decorates a result to delete a cookie from the response before the inner result executes.</summary>
    public static IResult WithDeleteCookie(
        this IResult inner, string name, Microsoft.AspNetCore.Http.CookieOptions options)
        => HttpResultFactory.Instance.WithDeleteCookie(inner, name, options);
}
