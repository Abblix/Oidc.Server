// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Diagnostics.CodeAnalysis;
using Abblix.Oidc.Server.AspNetCore;
using Abblix.Oidc.Server.AspNetCore.MultiTenancy;
using Abblix.Oidc.Server.Common.Validation;
using Abblix.Oidc.Server.MinimalApi.Filters;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;

namespace Abblix.Oidc.Server.MinimalApi;

/// <summary>
/// The filters every OIDC endpoint passes through, in the order they wrap the handler.
/// </summary>
internal static class OidcEndpointFilters
{
    /// <summary>Adds the filters to the OIDC route group.</summary>
    public static RouteGroupBuilder AddOidcEndpointFilters(this RouteGroupBuilder oidcGroup)
    {
        // Outermost, because the HTTPS redirect below builds an address from the host too.
        oidcGroup.AddEndpointFilter(RequireHostAsync);

        // Before every gate that reads the tenant of the request: a server serving its one tenant without tenant
        // resolution waits here for the tenants still being loaded at startup, as resolution would.
        oidcGroup.AddEndpointFilter(AwaitTenantLoadAsync);

        // HTTPS gates every endpoint, metadata included (a man-in-the-middle could rewrite jwks_uri), as the MVC
        // controllers do; a host needing an ungated probe route maps it outside MapOidcEndpoints.
        oidcGroup.AddEndpointFilter(RequireHttpsAsync);

        // A request that names no tenant has no issuer, keys or clients of its own, and is
        // answered 404 here rather than halfway through an endpoint that has already stored something.
        oidcGroup.AddEndpointFilter(RequireTenantAsync);

        // Wraps every filter and handler below, so a library refusal raised under the group gets a status the library
        // chose; inside the HTTPS gate, so a cleartext request never reaches keys or budgets.
        oidcGroup.AddEndpointFilter(new LibraryRefusalFilter());

        // RFC 6749 section 5.1 no-store on every response, as MVC does; registered before the validation filter so a
        // short-circuited 400 still carries it.
        oidcGroup.WithNoCache();

        // Group-scoped, so a host's own pipeline configuration cannot clobber the request validation.
        oidcGroup.AddEndpointFilter(new ValidationEndpointFilter());

        return oidcGroup;
    }

    /// <summary>
    /// Group endpoint filter mirroring the MVC controllers' <c>[RequireHttps]</c>: a non-HTTPS GET is redirected to
    /// the HTTPS URL and any other non-HTTPS method is refused, so client credentials and tokens are never served in
    /// cleartext (RFC 6749 section 3.2/section 10.1). Behind a TLS-terminating proxy the host must run <c>ForwardedHeaders</c> so
    /// <see cref="HttpRequest.IsHttps"/> reflects the edge, otherwise this filter blocks all traffic.
    /// </summary>
    private static async ValueTask<object?> RequireHttpsAsync(
        EndpointFilterInvocationContext context, EndpointFilterDelegate next)
    {
        var request = context.HttpContext.Request;
        if (request.IsHttps || HttpsRequirement.IsWaived(context.HttpContext))
            return await next(context);

        if (HttpMethods.IsGet(request.Method))
        {
            var target = new UriBuilder(
                Uri.UriSchemeHttps, request.Host.Host, request.Host.Port ?? -1,
                request.PathBase + request.Path, request.QueryString.Value).Uri;
            return Results.Redirect(target.AbsoluteUri);
        }

        return Results.StatusCode(StatusCodes.Status403Forbidden);
    }

    /// <summary>
    /// Group endpoint filter answering <c>invalid_request</c> to a request whose host no address of this server can be
    /// built from.
    /// </summary>
    private static async ValueTask<object?> RequireHostAsync(
        EndpointFilterInvocationContext context, EndpointFilterDelegate next)
        => HostRequirement.IsUnmet(context.HttpContext)
            ? ErrorFactory.InvalidRequest([ErrorFactory.UnusableHost]).Format(StatusCodes.Status400BadRequest)
            : await next(context);

    /// <summary>
    /// Group endpoint filter waiting, on a server serving its one tenant without tenant resolution, for the tenants
    /// still being loaded at startup.
    /// </summary>
    private static async ValueTask<object?> AwaitTenantLoadAsync(
        EndpointFilterInvocationContext context, EndpointFilterDelegate next)
    {
        await TenantLoad.AwaitAsync(context.HttpContext);
        return await next(context);
    }

    /// <summary>
    /// Group endpoint filter answering 404 to a request no tenant was resolved for.
    /// </summary>
    private static async ValueTask<object?> RequireTenantAsync(
        EndpointFilterInvocationContext context, EndpointFilterDelegate next)
    {
        return TenantRequirement.IsUnmet(context.HttpContext)
            ? Results.NotFound()
            : await next(context);
    }

    /// <summary>
    /// Applies the no-store cache headers (RFC 6749 section 5.1) through an endpoint filter, so the no-cache behavior is a
    /// property of the endpoint rather than something each <see cref="IResult"/> opts into individually. Applied
    /// group-wide before the validation filter, so it covers every OIDC response - handler success, handler error, and
    /// a request short-circuited by validation - matching the MVC controllers' class-level ResponseCache.
    /// </summary>
    [SuppressMessage("SonarLint", "S3241:Methods should not return values that are never used",
        Justification = "Fluent endpoint convention like WithName/RequireCors: it returns the builder to stay " +
                        "chainable, so a call site need not place it last even though none currently consumes the result.")]
    private static TBuilder WithNoCache<TBuilder>(this TBuilder builder) where TBuilder : IEndpointConventionBuilder
        => builder.AddEndpointFilter(async (context, next) =>
        {
            context.HttpContext.Response.SetNoCacheHeaders();
            return await next(context);
        });
}
