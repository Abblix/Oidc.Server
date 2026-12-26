// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Model;
using Microsoft.AspNetCore.Http;
using Microsoft.Net.Http.Headers;
using CookieOptions = Microsoft.AspNetCore.Http.CookieOptions;

namespace Abblix.Oidc.Server.AspNetCore.Formatters;

/// <summary>
/// Headers, cookies and OAuth errors on the results of any transport, so both adapters emit identical HTTP shapes.
/// </summary>
internal static class ResultFactoryExtensions
{
    /// <summary>Sets a response header, replacing the value it had.</summary>
    public static TResult WithHeader<TResult>(
        this IResultFactory<TResult> results, TResult inner, string name, string value)
        where TResult : class
        => results.Decorate(inner, response => response.Headers[name] = value);

    /// <summary>
    /// Appends each value as a separate header line, for a header the wire form expects several lines of (e.g. RFC 9449
    /// section 7.1 dual <c>WWW-Authenticate</c> emission for DPoP and Bearer).
    /// </summary>
    public static TResult WithAppendHeader<TResult>(
        this IResultFactory<TResult> results, TResult inner, string name, IEnumerable<string> values)
        where TResult : class
        => results.Decorate(inner, response =>
        {
            foreach (var value in values)
                response.Headers.Append(name, value);
        });

    /// <summary>
    /// Adds the anti-framing headers to a self-rendered HTML result (the form_post auto-submit page) so it can never be
    /// embedded in another origin's frame (clickjacking defense, RFC 9700 Section 4.16). The check_session page cannot
    /// use this path: its CSP carries a per-request nonce generated inside the result, so it sets the header itself.
    /// </summary>
    public static TResult WithAntiFramingHeaders<TResult>(this IResultFactory<TResult> results, TResult inner)
        where TResult : class
        => results.WithHeader(
            results.WithHeader(inner, HeaderNames.ContentSecurityPolicy, AntiFramingHeaders.ContentSecurityPolicy),
            HeaderNames.XFrameOptions,
            AntiFramingHeaders.XFrameOptions);

    /// <summary>Appends a cookie to the response.</summary>
    public static TResult WithAppendCookie<TResult>(
        this IResultFactory<TResult> results, TResult inner, string name, string value, CookieOptions options)
        where TResult : class
        => results.Decorate(inner, response => response.Cookies.Append(name, value, options));

    /// <summary>Deletes a cookie from the response.</summary>
    public static TResult WithDeleteCookie<TResult>(
        this IResultFactory<TResult> results, TResult inner, string name, CookieOptions options)
        where TResult : class
        => results.Decorate(inner, response => response.Cookies.Delete(name, options));

    /// <summary>The JSON error body of RFC 6749 section 5.2.</summary>
    public static TResult Error<TResult>(this IResultFactory<TResult> results, OidcError error, int statusCode)
        where TResult : class
        => results.Object(new ErrorResponse(error.Error, error.ErrorDescription), statusCode);

    /// <summary>
    /// Formats an <see cref="OidcError"/> as an appropriate HTTP error response per RFC 6750 Section 3.
    /// Bearer token errors (<c>invalid_token</c>) return HTTP 401 with only a <c>WWW-Authenticate</c> header
    /// and no response body. Scope errors (<c>insufficient_scope</c>) return HTTP 403 with the header.
    /// Client authentication failures (<c>invalid_client</c>) return HTTP 401 with a Basic challenge where one is
    /// owed (OAuth 2.1 section 3.2.4), and the fallback status without one otherwise,
    /// and the JSON error body per RFC 6749 Section 5.2.
    /// <c>invalid_request</c> returns HTTP 400 with the JSON body whatever the fallback (RFC 6749 Section 5.2,
    /// RFC 6750 Section 3.1), and a <see cref="BearerRequestError"/> adds a Bearer challenge carrying it. All other
    /// errors use the specified fallback status code with a JSON body.
    /// </summary>
    /// <param name="results">Creates the results of the transport.</param>
    /// <param name="error">The OIDC error to format.</param>
    /// <param name="fallbackStatusCode">The HTTP status code to use for non-token errors.</param>
    /// <param name="realm">Optional realm value identifying the protection space (typically the issuer URI).</param>
    public static TResult Format<TResult>(
        this IResultFactory<TResult> results, OidcError error, int fallbackStatusCode, string? realm)
        where TResult : class
    {
        if (results.FormatRefusal(error) is { } refusal)
            return refusal;

        // The Bearer challenge is built only in arms that send it: building it refuses a code or scope outside
        // RFC 6750 section 3, which an answer without that header must not fail on.
        return error switch
        {
            { Error: ErrorCodes.InvalidToken } => results.WithHeader(
                results.Empty(StatusCodes.Status401Unauthorized),
                HeaderNames.WWWAuthenticate,
                WwwAuthenticateBuilder.BuildBearerChallenge(error, realm)),

            { Error: ErrorCodes.InsufficientScope } => results.WithHeader(
                results.Empty(StatusCodes.Status403Forbidden),
                HeaderNames.WWWAuthenticate,
                WwwAuthenticateBuilder.BuildBearerChallenge(error, realm)),

            // draft-ietf-oauth-v2-1-17 section 3.2.4: 401 with a Basic challenge for a client that used HTTP Basic
            // (RFC 7617 has no error attributes); other client authentication refusals take the endpoint's status.
            { Error: ErrorCodes.InvalidClient, BasicChallengeOwed: true } => results.WithHeader(
                results.Error(error, StatusCodes.Status401Unauthorized),
                HeaderNames.WWWAuthenticate,
                WwwAuthenticateBuilder.BuildBasicChallenge(realm)),

            // RFC 6750 section 3: a Bearer-protected endpoint refusing how the token was included "MUST include the
            // HTTP "WWW-Authenticate" response header field", and the Bearer challenge carries the error
            BearerRequestError => results.WithHeader(
                results.Error(error, StatusCodes.Status400BadRequest),
                HeaderNames.WWWAuthenticate,
                WwwAuthenticateBuilder.BuildBearerChallenge(error, realm)),

            // RFC 6749 section 5.2 and RFC 6750 section 3.1 answer invalid_request with 400, whatever status the
            // endpoint's other errors take.
            { Error: ErrorCodes.InvalidRequest } => results.Error(error, StatusCodes.Status400BadRequest),

            _ => results.Error(error, fallbackStatusCode),
        };
    }

    /// <summary>
    /// Formats an <see cref="OidcError"/> as an HTTP error response that advertises the DPoP
    /// scheme (RFC 9449 section 7.1) on the <c>WWW-Authenticate</c> header, optionally alongside the
    /// Bearer scheme. <see cref="UseDPoPNonceError"/> additionally emits the <c>DPoP-Nonce</c>
    /// response header so the client can echo the freshly issued nonce on retry.
    /// </summary>
    public static TResult Format<TResult>(
        this IResultFactory<TResult> results,
        OidcError error,
        int fallbackStatusCode,
        string? realm,
        IEnumerable<string> dpopAlgs,
        bool advertiseBearer)
        where TResult : class
    {
        if (results.FormatRefusal(error) is { } refusal)
            return refusal;

        var challenges = WwwAuthenticateBuilder.BuildChallenges(error, realm, dpopAlgs, advertiseBearer);
        var result = error switch
        {
            InvalidDPoPProofError or UseDPoPNonceError or { Error: ErrorCodes.InvalidToken }
                => results.Empty(StatusCodes.Status401Unauthorized),

            { Error: ErrorCodes.InsufficientScope } => results.Empty(StatusCodes.Status403Forbidden),

            _ => results.Error(error, fallbackStatusCode),
        };

        result = results.WithAppendHeader(result, HeaderNames.WWWAuthenticate, challenges);
        if (error is UseDPoPNonceError { Nonce: var nonce })
            result = results.WithHeader(result, HttpRequestHeaders.DPoPNonce, nonce);

        return result;
    }

    /// <summary>
    /// Answers a caller that has spent its budget of requests: 429, with the interval the limiter named and no
    /// body, because the status says the whole of it and no registered error code means "you asked too often".
    /// The header is left off when the limiter named no interval - one saying nothing is worse than none.
    /// A client whose metadata document could not be had for now is answered 503 with no body, the status
    /// draft-ietf-oauth-client-id-metadata-document-03 section 6.1 names (experimental).
    /// </summary>
    /// <remarks>
    /// Every way of formatting an error passes through here first, so a refusal cannot take the status of
    /// whichever endpoint it happened to arrive at.
    /// </remarks>
    private static TResult? FormatRefusal<TResult>(this IResultFactory<TResult> results, OidcError error)
        where TResult : class
        => error switch
        {
            TooManyRequestsError { RetryAfter: { } interval } => results.WithHeader(
                results.Empty(StatusCodes.Status429TooManyRequests),
                HeaderNames.RetryAfter,
                HttpResponseExtensions.RetryAfterHeaderValue(interval)),

            TooManyRequestsError => results.Empty(StatusCodes.Status429TooManyRequests),

#pragma warning disable ABX9001 // The refusal of the experimental Client ID Metadata Documents
            ClientTemporarilyUnavailableError => results.Empty(StatusCodes.Status503ServiceUnavailable),
#pragma warning restore ABX9001

            _ => null,
        };
}
