// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.AspNetCore.Formatters;
using Abblix.Oidc.Server.Common.Interfaces;
using Microsoft.AspNetCore.Http;

namespace Abblix.Oidc.Server.MinimalApi.Formatters;

/// <summary>
/// Creates Minimal API results, whose objects are written by the HTTP JSON options of the host.
/// </summary>
internal sealed class HttpResultFactory : IResultFactory<IResult>
{
    public static readonly HttpResultFactory Instance = new();

    /// <inheritdoc />
    public IResult Object<TBody>(TBody body, int statusCode = StatusCodes.Status200OK) => Results.Json(body, statusCode: statusCode);

    /// <inheritdoc />
    public IResult Json<TBody>(TBody body, int? statusCode = null) => Results.Json(body, statusCode: statusCode);

    /// <inheritdoc />
    public IResult Content(string content, string contentType) => Results.Content(content, contentType);

    /// <inheritdoc />
    public IResult Empty(int statusCode) => Results.StatusCode(statusCode);

    /// <inheritdoc />
    public IResult Redirect(string location) => Results.Redirect(location);

    /// <inheritdoc />
    public IResult SeeOther(string location) => new SeeOtherResult(location);

    /// <inheritdoc />
    public IResult FormPost(IParametersProvider parametersProvider, object payload, Uri action)
        => new FormPostResult(parametersProvider, payload, action);

    /// <inheritdoc />
    public IResult Execute(Func<HttpContext, Task> write) => new DelegateResult(write);

    /// <inheritdoc />
    public IResult Decorate(IResult inner, Action<HttpResponse> decorate) => new ResultDecorator(inner, decorate);

    private sealed class DelegateResult(Func<HttpContext, Task> write) : IResult
    {
        public Task ExecuteAsync(HttpContext httpContext) => write(httpContext);
    }

    private sealed class ResultDecorator(IResult inner, Action<HttpResponse> decorate) : IResult
    {
        public async Task ExecuteAsync(HttpContext httpContext)
        {
            decorate(httpContext.Response);
            await inner.ExecuteAsync(httpContext);
        }
    }
}
