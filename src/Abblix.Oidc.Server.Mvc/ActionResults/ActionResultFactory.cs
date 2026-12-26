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
using Microsoft.AspNetCore.Mvc;

namespace Abblix.Oidc.Server.Mvc.ActionResults;

/// <summary>
/// Creates MVC action results, whose objects are written by the output formatters and JSON options of the host's MVC.
/// </summary>
internal sealed class ActionResultFactory : ResultFactory<ActionResult>
{
    public static readonly ActionResultFactory Instance = new();

    /// <inheritdoc />
    public override ActionResult Object<TBody>(TBody body, int statusCode = StatusCodes.Status200OK) => statusCode switch
    {
        StatusCodes.Status200OK => new OkObjectResult(body),
        StatusCodes.Status400BadRequest => new BadRequestObjectResult(body),
        StatusCodes.Status401Unauthorized => new UnauthorizedObjectResult(body),
        _ => new ObjectResult(body) { StatusCode = statusCode },
    };

    /// <inheritdoc />
    public override ActionResult Json<TBody>(TBody body, int? statusCode = null) => new JsonResult(body) { StatusCode = statusCode };

    /// <inheritdoc />
    public override ActionResult Content(string content, string contentType)
        => new ContentResult { Content = content, ContentType = contentType };

    /// <inheritdoc />
    public override ActionResult Empty(int statusCode) => statusCode switch
    {
        StatusCodes.Status200OK => new OkResult(),
        StatusCodes.Status204NoContent => new NoContentResult(),
        _ => new StatusOnlyResult(statusCode),
    };

    /// <inheritdoc />
    public override ActionResult Redirect(string location) => new RedirectResult(location);

    /// <inheritdoc />
    public override ActionResult SeeOther(string location) => new SeeOtherResult(location);

    /// <inheritdoc />
    public override ActionResult FormPost(IParametersProvider parametersProvider, object payload, Uri action)
        => new OkObjectResult(payload) { Formatters = { new AutoPostFormatter(parametersProvider, action) } };

    /// <inheritdoc />
    public override ActionResult Execute(Func<HttpContext, Task> write) => new DelegateResult(write);

    /// <inheritdoc />
    public override ActionResult Decorate(ActionResult inner, Action<HttpResponse> decorate)
        => new ActionResultDecorator(inner, decorate);

    private sealed class DelegateResult(Func<HttpContext, Task> write) : ActionResult
    {
        public override Task ExecuteResultAsync(ActionContext context) => write(context.HttpContext);
    }
}
