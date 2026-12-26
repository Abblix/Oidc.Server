// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common.Interfaces;
using Microsoft.AspNetCore.Http;

namespace Abblix.Oidc.Server.AspNetCore.Formatters;

/// <summary>
/// Creates the results of one transport, so that what a response says is decided once and each adapter supplies only
/// how its framework writes it.
/// </summary>
/// <typeparam name="TResult">The transport's result type: an MVC action result or a Minimal API result.</typeparam>
internal interface IResultFactory<TResult> where TResult : class
{
    /// <summary>A response body written the way the host's framework writes an object an endpoint returns.</summary>
    /// <param name="body">The object to write.</param>
    /// <param name="statusCode">The status the response carries.</param>
    TResult Object<TBody>(TBody body, int statusCode = StatusCodes.Status200OK);

    /// <summary>A response body that is JSON whatever the request accepts.</summary>
    /// <param name="body">The object to write.</param>
    /// <param name="statusCode">The status the response carries, 200 where none is named.</param>
    TResult Json<TBody>(TBody body, int? statusCode = null);

    /// <summary>A text body of the given media type.</summary>
    /// <param name="content">The text to write.</param>
    /// <param name="contentType">The media type of the text.</param>
    TResult Content(string content, string contentType);

    /// <summary>A status with no body at all.</summary>
    /// <param name="statusCode">The status the response carries.</param>
    TResult Empty(int statusCode);

    /// <summary>A 302 redirect.</summary>
    /// <param name="location">The address the user agent is sent to.</param>
    TResult Redirect(string location);

    /// <summary>A 303 redirect, which the user agent follows with a GET whatever the method of the request.</summary>
    /// <param name="location">The address the user agent is sent to.</param>
    TResult SeeOther(string location);

    /// <summary>The self-submitting page of the OAuth 2.0 Form Post Response Mode.</summary>
    /// <param name="parametersProvider">Turns the payload into the fields of the form.</param>
    /// <param name="payload">The object whose parameters the form carries.</param>
    /// <param name="action">The address the form is submitted to.</param>
    TResult FormPost(IParametersProvider parametersProvider, object payload, Uri action);

    /// <summary>A result that writes the response itself, on every execution anew.</summary>
    /// <param name="write">Writes the response.</param>
    TResult Execute(Func<HttpContext, Task> write);

    /// <summary>A result that shapes the response before the inner result executes.</summary>
    /// <param name="inner">The result executed after the response is shaped.</param>
    /// <param name="decorate">Shapes the response.</param>
    TResult Decorate(TResult inner, Action<HttpResponse> decorate);
}
