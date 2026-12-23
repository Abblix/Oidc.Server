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
    /// Maps the Access Evaluation and Access Evaluations APIs at their default paths (section 10.1, table 1), and each
    /// search the host registered (<see cref="ISubjectSearch"/>, <see cref="IResourceSearch"/>,
    /// <see cref="IActionSearch"/>), as one group for the host to put its policies on.
    /// </summary>
    /// <remarks>
    /// Every answer of the group carries the caller's <c>X-Request-ID</c>, and a failure of the decision point is a 500
    /// with a fixed error message string, logged once with the exception (sections 10.1.2 and 10.1.3).
    ///
    /// Nothing about who may call is decided here - the specification leaves authentication to the
    /// deployment (section 2) - so the group is returned for the host to require whatever it requires,
    /// and to declare the refusals its requirements produce. What IS declared per route is the shape
    /// the standard fixes for it: the answer, and the 400 and 500 of section 10.1.2.
    /// </remarks>
    public static RouteGroupBuilder MapAuthZenEndpoints(this IEndpointRouteBuilder routes)
    {
        var group = routes.MapGroup(string.Empty);
        ((IEndpointConventionBuilder)group).Finally(ApiAnswer.Wrap);

        MapApi<AuthZenDecision>(
            group, AuthZenPaths.Evaluation, AuthZenHandlers.EvaluateAsync, "AuthZenAccessEvaluation");
        MapApi<AccessEvaluationsResponse>(
            group, AuthZenPaths.Evaluations, AuthZenHandlers.EvaluateManyAsync, "AuthZenAccessEvaluations");

        var searches = routes.ServiceProvider.GetRequiredService<ServedSearches>();
        if (searches.Subjects)
        {
            MapApi<SubjectSearchResponse>(
                group, AuthZenPaths.SearchSubject, AuthZenSearchHandlers.SearchSubjectsAsync, "AuthZenSubjectSearch");
        }

        if (searches.Resources)
        {
            MapApi<ResourceSearchResponse>(
                group, AuthZenPaths.SearchResource, AuthZenSearchHandlers.SearchResourcesAsync, "AuthZenResourceSearch");
        }

        if (searches.Actions)
        {
            MapApi<ActionSearchResponse>(
                group, AuthZenPaths.SearchAction, AuthZenSearchHandlers.SearchActionsAsync, "AuthZenActionSearch");
        }

        return group;
    }

    // What the standard fixes for every API: the answer, the 400 and the 500 of section 10.1.2.
    private static void MapApi<TAnswer>(RouteGroupBuilder group, string path, Delegate handler, string name)
        => group.MapPost(path, handler)
            .WithName(name)
            .Produces<TAnswer>()
            .Produces(StatusCodes.Status400BadRequest, typeof(string), RefusalMediaType)
            .Produces(StatusCodes.Status500InternalServerError, typeof(string), RefusalMediaType);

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
    /// The endpoints echo it on their own answers. This covers what the pipeline answers before they are reached - no
    /// token, too many requests - so register it above whatever answers those, since the specification asks for the
    /// echo on EVERY response to a request that carried one (section 10.1.3).
    /// </remarks>
    public static IApplicationBuilder UseAuthZenRequestId(this IApplicationBuilder app)
        => app.UseWhen(
            context => IsApi(context.Request.Path, app.ApplicationServices),
            surface => surface.Use((context, next) =>
                RequestIdEcho.TryEcho(context, out var refusal) ? next(context) : refusal.ExecuteAsync(context)));

    private static bool IsApi(PathString path, IServiceProvider services)
        => path.StartsWithSegments(AuthZenPaths.ApiPrefix)
            || path.StartsWithSegments(
                services.GetRequiredService<IOptions<AuthZenServerOptions>>().Value.IdentifierPath.Add(AuthZenPaths.ApiPrefix));
}
