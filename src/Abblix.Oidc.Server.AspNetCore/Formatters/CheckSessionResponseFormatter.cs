// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net.Mime;
using System.Security.Cryptography;
using Abblix.Oidc.Server.Endpoints.CheckSession.Interfaces;
using Microsoft.AspNetCore.Http;

namespace Abblix.Oidc.Server.AspNetCore.Formatters;

/// <summary>
/// Produces the check-session iframe document, generating a per-request CSP nonce to protect the inline script.
/// </summary>
/// <typeparam name="TResult">The transport's result type: an MVC action result or a Minimal API result.</typeparam>
/// <param name="results">Creates the results of the transport.</param>
internal sealed class CheckSessionResponseFormatter<TResult>(IResultFactory<TResult> results)
    : ICheckSessionResponseFormatter<TResult>
    where TResult : class
{
    private const string NoncePlaceholder = "{{nonce}}";
    private const int NonceByteLength = 16;

    /// <inheritdoc />
    /// <remarks>
    /// The result carries only the template and draws a fresh nonce on each execution, so it stays safe to cache while
    /// still producing a unique nonce per request.
    /// </remarks>
    public Task<TResult> FormatResponseAsync(CheckSessionResponse response)
        => Task.FromResult(results.Execute(context => WriteAsync(context, response.HtmlContent)));

    private static Task WriteAsync(HttpContext context, string htmlTemplate)
    {
        var nonce = Convert.ToBase64String(RandomNumberGenerator.GetBytes(NonceByteLength));
        var htmlContent = htmlTemplate.Replace(NoncePlaceholder, nonce);

        var response = context.Response;
        response.StatusCode = StatusCodes.Status200OK;
        response.ContentType = MediaTypeNames.Text.Html;
        response.Headers.ContentSecurityPolicy = $"default-src 'none'; script-src 'nonce-{nonce}'";

        // The token is the request's own: a browser that navigates away mid-write aborts the
        // request, and without it the write goes on against a connection nobody is reading.
        return response.WriteAsync(htmlContent, context.RequestAborted);
    }
}
