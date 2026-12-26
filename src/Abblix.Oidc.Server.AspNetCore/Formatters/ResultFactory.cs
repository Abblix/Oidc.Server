// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Model;
using Microsoft.AspNetCore.Http;
using Microsoft.Net.Http.Headers;
using CookieOptions = Microsoft.AspNetCore.Http.CookieOptions;

namespace Abblix.Oidc.Server.AspNetCore.Formatters;

/// <summary>
/// Creates the results of one transport, so that what a response says is decided once and each adapter supplies only
/// how its framework writes it.
/// </summary>
/// <typeparam name="TResult">The transport's result type: an MVC action result or a Minimal API result.</typeparam>
internal abstract class ResultFactory<TResult> where TResult : class
{
    /// <summary>A response body written the way the host's framework writes an object an endpoint returns.</summary>
    /// <param name="body">The object to write.</param>
    /// <param name="statusCode">The status the response carries.</param>
    public abstract TResult Object<TBody>(TBody body, int statusCode = StatusCodes.Status200OK);

    /// <summary>A response body that is JSON whatever the request accepts.</summary>
    /// <param name="body">The object to write.</param>
    /// <param name="statusCode">The status the response carries, 200 where none is named.</param>
    public abstract TResult Json<TBody>(TBody body, int? statusCode = null);

    /// <summary>A text body of the given media type.</summary>
    /// <param name="content">The text to write.</param>
    /// <param name="contentType">The media type of the text.</param>
    public abstract TResult Content(string content, string contentType);

    /// <summary>A status with no body at all.</summary>
    /// <param name="statusCode">The status the response carries.</param>
    public abstract TResult Empty(int statusCode);

    /// <summary>A 302 redirect.</summary>
    /// <param name="location">The address the user agent is sent to.</param>
    public abstract TResult Redirect(string location);

    /// <summary>A 303 redirect, which the user agent follows with a GET whatever the method of the request.</summary>
    /// <param name="location">The address the user agent is sent to.</param>
    public abstract TResult SeeOther(string location);

    /// <summary>The self-submitting page of the OAuth 2.0 Form Post Response Mode.</summary>
    /// <param name="parametersProvider">Turns the payload into the fields of the form.</param>
    /// <param name="payload">The object whose parameters the form carries.</param>
    /// <param name="action">The address the form is submitted to.</param>
    public abstract TResult FormPost(IParametersProvider parametersProvider, object payload, Uri action);

    /// <summary>A result that writes the response itself, on every execution anew.</summary>
    /// <param name="write">Writes the response.</param>
    public abstract TResult Execute(Func<HttpContext, Task> write);

    /// <summary>A result that shapes the response before the inner result executes.</summary>
    /// <param name="inner">The result executed after the response is shaped.</param>
    /// <param name="decorate">Shapes the response.</param>
    public abstract TResult Decorate(TResult inner, Action<HttpResponse> decorate);

    /// <summary>Sets a response header, replacing the value it had.</summary>
    public TResult WithHeader(
        TResult inner, string name, string value)
        => Decorate(inner, response => response.Headers[name] = value);

    /// <summary>
    /// Appends each value as a separate header line, for a header the wire form expects several lines of (e.g. RFC 9449
    /// section 7.1 dual <c>WWW-Authenticate</c> emission for DPoP and Bearer).
    /// </summary>
    public TResult WithAppendHeader(
        TResult inner, string name, IEnumerable<string> values)
        => Decorate(inner, response =>
        {
            foreach (var value in values)
                response.Headers.Append(name, value);
        });

    /// <summary>
    /// Adds the anti-framing headers to a self-rendered HTML result (the form_post auto-submit page) so it can never be
    /// embedded in another origin's frame (clickjacking defense, RFC 9700 Section 4.16). The check_session page cannot
    /// use this path: its CSP carries a per-request nonce generated inside the result, so it sets the header itself.
    /// </summary>
    public TResult WithAntiFramingHeaders(TResult inner)
        => WithHeader(
            WithHeader(inner, HeaderNames.ContentSecurityPolicy, AntiFramingHeaders.ContentSecurityPolicy),
            HeaderNames.XFrameOptions,
            AntiFramingHeaders.XFrameOptions);

    /// <summary>Appends a cookie to the response.</summary>
    public TResult WithAppendCookie(
        TResult inner, string name, string value, CookieOptions options)
        => Decorate(inner, response => response.Cookies.Append(name, value, options));

    /// <summary>Deletes a cookie from the response.</summary>
    public TResult WithDeleteCookie(
        TResult inner, string name, CookieOptions options)
        => Decorate(inner, response => response.Cookies.Delete(name, options));

    /// <summary>The JSON error body of RFC 6749 section 5.2.</summary>
    public TResult Error(OidcError error, int statusCode)
        => Object(new ErrorResponse(error.Error, error.ErrorDescription), statusCode);
}
