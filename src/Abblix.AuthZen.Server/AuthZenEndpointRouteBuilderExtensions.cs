// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace Abblix.AuthZen.Server;

/// <summary>Maps the AuthZEN Authorization API 1.0 HTTPS binding over the registered decision point.</summary>
public static class AuthZenEndpointRouteBuilderExtensions
{
    /// <summary>A refusal is an error message string (section 10.1.2).</summary>
    private const string RefusalMediaType = "text/plain";

    /// <summary>
    /// Maps the Access Evaluation, Access Evaluations, Resource Search and Action Search APIs at their default paths
    /// (section 10.1, table 1), and Subject Search when the host registered <see cref="ISubjectSearch"/>, as one group
    /// for the host to put its policies on.
    /// </summary>
    /// <remarks>
    /// Nothing about who may call is decided here - the specification leaves authentication to the
    /// deployment (section 2) - so the group is returned for the host to require whatever it requires,
    /// and to declare the refusals its requirements produce. What IS declared per route is the shape
    /// the standard fixes for it: the answer, and the 400 of section 10.1.2.
    /// </remarks>
    public static RouteGroupBuilder MapAuthZenEndpoints(this IEndpointRouteBuilder routes)
    {
        var group = routes.MapGroup(string.Empty);

        group.MapPost(AuthZenPaths.Evaluation, AuthZenHandlers.EvaluateAsync)
            .WithName("AuthZenAccessEvaluation")
            .Produces<AuthZenDecision>()
            .Produces(StatusCodes.Status400BadRequest, typeof(string), RefusalMediaType);

        group.MapPost(AuthZenPaths.Evaluations, AuthZenHandlers.EvaluateManyAsync)
            .WithName("AuthZenAccessEvaluations")
            .Produces<AccessEvaluationsResponse>()
            .Produces(StatusCodes.Status400BadRequest, typeof(string), RefusalMediaType);

        if (routes.ServiceProvider.GetRequiredService<IServiceProviderIsService>().IsService(typeof(ISubjectSearch)))
        {
            group.MapPost(AuthZenPaths.SearchSubject, AuthZenSearchHandlers.SearchSubjectsAsync)
                .WithName("AuthZenSubjectSearch")
                .Produces<SubjectSearchResponse>()
                .Produces(StatusCodes.Status400BadRequest, typeof(string), RefusalMediaType);
        }

        group.MapPost(AuthZenPaths.SearchResource, AuthZenSearchHandlers.SearchResourcesAsync)
            .WithName("AuthZenResourceSearch")
            .Produces<ResourceSearchResponse>()
            .Produces(StatusCodes.Status400BadRequest, typeof(string), RefusalMediaType);

        group.MapPost(AuthZenPaths.SearchAction, AuthZenSearchHandlers.SearchActionsAsync)
            .WithName("AuthZenActionSearch")
            .Produces<ActionSearchResponse>()
            .Produces(StatusCodes.Status400BadRequest, typeof(string), RefusalMediaType);

        return group;
    }

    /// <summary>Maps the metadata document (section 9.2) at its well-known path.</summary>
    /// <remarks>
    /// Returned for the host to open: a caller reads this to learn where to present a token, so it
    /// cannot be asked for one first, and which anonymous pacing to put on it is the host's.
    /// </remarks>
    public static RouteHandlerBuilder MapAuthZenMetadata(this IEndpointRouteBuilder routes)
    {
        var bare = routes.MapGet(AuthZenPaths.Metadata, AuthZenHandlers.DescribeAsync)
            .WithName("AuthZenMetadata")
            .Produces<AuthZenMetadata>();

        // An identifier with a path has its document under that path (section 9.2).
        var nested = routes.MapGet(AuthZenPaths.Metadata + "/{**path}", AuthZenHandlers.DescribeAsync)
            .ExcludeFromDescription();

        return new RouteHandlerBuilder([bare, nested]);
    }

    /// <summary>
    /// Echoes the caller's request identifier onto every response of the API surface, and refuses with a 400 an
    /// identifier that is not printable ASCII, before anything else is asked.
    /// </summary>
    /// <remarks>
    /// Middleware rather than an endpoint filter, because the specification asks for the echo on EVERY
    /// response to a request that carried one (section 10.1.3), and the refusals a pipeline answers
    /// before any handler runs - no token, too many requests - are responses too: register it above
    /// whatever answers them. The header is written when the response STARTS rather than when the
    /// request arrives, and that alone is what keeps it on a 500: an exception handler clears the
    /// response before writing its own, so a header set earlier goes with it, while a callback on the
    /// response start fires for the handler's response too, wherever this middleware sits.
    /// </remarks>
    public static IApplicationBuilder UseAuthZenRequestId(this IApplicationBuilder app)
        => app.UseWhen(
            context => IsApi(context.Request.Path, app.ApplicationServices),
            surface => surface.Use((context, next) =>
            {
                if (context.Request.Headers.TryGetValue(AuthZenHeaders.RequestId, out var requestId))
                {
                    // A response header cannot carry it, and the failure would come after the decision was drawn.
                    if (!requestId.All(AuthZenHeaders.IsRequestId))
                    {
                        return AuthZenBinding
                            .BadRequest($"'{AuthZenHeaders.RequestId}' must be printable ASCII.")
                            .ExecuteAsync(context);
                    }

                    context.Response.OnStarting(() =>
                    {
                        context.Response.Headers[AuthZenHeaders.RequestId] = requestId;
                        return Task.CompletedTask;
                    });
                }

                return next(context);
            }));

    private static bool IsApi(PathString path, IServiceProvider services)
        => path.StartsWithSegments(AuthZenPaths.ApiPrefix)
            || path.StartsWithSegments(
                services.GetRequiredService<IOptions<AuthZenServerOptions>>().Value.IdentifierPath.Add(AuthZenPaths.ApiPrefix));
}
