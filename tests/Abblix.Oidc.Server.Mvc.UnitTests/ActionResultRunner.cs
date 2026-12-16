// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Text;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Abstractions;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;

namespace Abblix.Oidc.Server.Mvc.UnitTests;

// Executed rather than inspected: the headers are applied by a decorator only while the result executes.
internal static class ActionResultRunner
{
    internal sealed record Response(int StatusCode, IHeaderDictionary Headers, string Body);

    internal static async Task<Response> RunAsync(ActionResult result)
    {
        var services = new ServiceCollection();
        services.AddLogging();

        // The object results write their body through MVC's output formatters, which only exist once the MVC
        // core services are registered - without them the execution fails on a missing result executor.
        services.AddMvcCore();

        await using var provider = services.BuildServiceProvider();

        var (context, body) = CreateContext(provider);
        await result.ExecuteResultAsync(context);

        return Capture(context, body);
    }

    // Only results that write without awaiting can take the synchronous path.
    internal static Response Run(ActionResult result)
    {
        var services = new ServiceCollection();
        services.AddLogging();

        using var provider = services.BuildServiceProvider();

        var (context, body) = CreateContext(provider);
        result.ExecuteResult(context);

        return Capture(context, body);
    }

    private static (ActionContext Context, MemoryStream Body) CreateContext(IServiceProvider provider)
    {
        var body = new MemoryStream();
        var httpContext = new DefaultHttpContext
        {
            RequestServices = provider,
            Response = { Body = body },
        };

        return (new ActionContext(httpContext, new RouteData(), new ActionDescriptor()), body);
    }

    private static Response Capture(ActionContext context, MemoryStream body)
        => new(
            context.HttpContext.Response.StatusCode,
            context.HttpContext.Response.Headers,
            Encoding.UTF8.GetString(body.ToArray()));
}
