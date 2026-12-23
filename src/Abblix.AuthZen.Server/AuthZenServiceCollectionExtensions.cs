// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using Abblix.Jwt;
using Abblix.Jwt.Signing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;

namespace Abblix.AuthZen.Server;

/// <summary>Registers a decision point behind the AuthZEN wire.</summary>
public static class AuthZenServiceCollectionExtensions
{
    /// <summary>
    /// Registers <typeparamref name="TDecisionPoint"/> as the decision point, scoped to the request, and
    /// returns the options for the host to name the decision point identifier on.
    /// </summary>
    /// <remarks>
    /// Scoped rather than singleton on purpose: a batch names one resource many times, and a decision
    /// point that reads it once per request needs somewhere to keep what it read. The identifier is
    /// validated at start-up against what section 9.1.1 requires of it, because a document naming an
    /// identifier a caller cannot have fetched it under is one the caller MUST NOT use (section 9.2.3) -
    /// and that refusal happens at the caller, where nobody here sees it.
    /// </remarks>
    public static OptionsBuilder<AuthZenServerOptions> AddAuthZen<TDecisionPoint>(this IServiceCollection services)
        where TDecisionPoint : class, IPolicyDecisionPoint
    {
        services.AddScoped<IPolicyDecisionPoint, TDecisionPoint>();
        services.AddJsonWebTokens();
        services.TryAddSingleton<ServedSearches>();
        services.TryAddSingleton<MetadataDocument>();

        // The identifier is published verbatim. Appending the default paths to a trailing slash would double it.
        return services.AddOptions<AuthZenServerOptions>()
            .Validate(
                options => IsPublishableIdentifier(options.PolicyDecisionPoint),
                $"{nameof(AuthZenServerOptions)}.{nameof(AuthZenServerOptions.PolicyDecisionPoint)} must be an "
                + "absolute https URL without query or fragment (AuthZEN Authorization API 1.0, section 9.1.1) "
                + "and without a trailing slash, since the default paths are appended to it.")
            .Validate(
                options => options.MaxEvaluations > 0,
                $"{nameof(AuthZenServerOptions)}.{nameof(AuthZenServerOptions.MaxEvaluations)} must be positive.")
            .Validate(
                options => options.MaxPageSize is null or > 0,
                $"{nameof(AuthZenServerOptions)}.{nameof(AuthZenServerOptions.MaxPageSize)} must be positive or unset.")
            .Validate(
                options => options.Capabilities.All(IsUrn),
                $"{nameof(AuthZenServerOptions)}.{nameof(AuthZenServerOptions.Capabilities)} must be URNs (section 9.1.2).")
            .Validate(
                options => options.MetadataLifetime >= TimeSpan.Zero,
                $"{nameof(AuthZenServerOptions)}.{nameof(AuthZenServerOptions.MetadataLifetime)} must not be negative.")
            .Validate<SigningAlgorithmsProvider, IDataSigner>(
                CanSign,
                $"{nameof(AuthZenServerOptions)}.{nameof(AuthZenServerOptions.MetadataSigningKey)} must name its "
                + "algorithm and be a key something can sign with: its private half, or an external key backend.")
            .ValidateOnStart();
    }

    /// <summary>
    /// Turns the Subject Search API on: the route is mapped and the metadata names it. Registered before
    /// the endpoints are mapped, scoped to the request like the decision point.
    /// </summary>
    public static IServiceCollection AddAuthZenSubjectSearch<TSubjectSearch>(this IServiceCollection services)
        where TSubjectSearch : class, ISubjectSearch
        => services.AddScoped<ISubjectSearch, TSubjectSearch>();

    /// <summary>
    /// Turns the Resource Search API on: the route is mapped and the metadata names it. Registered before the endpoints
    /// are mapped, scoped to the request like the decision point.
    /// </summary>
    public static IServiceCollection AddAuthZenResourceSearch<TResourceSearch>(this IServiceCollection services)
        where TResourceSearch : class, IResourceSearch
        => services.AddScoped<IResourceSearch, TResourceSearch>();

    /// <summary>
    /// Turns the Action Search API on: the route is mapped and the metadata names it. Registered before the endpoints are
    /// mapped, scoped to the request like the decision point.
    /// </summary>
    public static IServiceCollection AddAuthZenActionSearch<TActionSearch>(this IServiceCollection services)
        where TActionSearch : class, IActionSearch
        => services.AddScoped<IActionSearch, TActionSearch>();

    // Asked of the parts that sign, so that a key accepted here does not fail on the first metadata request.
    private static bool CanSign(AuthZenServerOptions options, SigningAlgorithmsProvider algorithms, IDataSigner signer)
        => options.MetadataSigningKey is not { } key
            || (key.Algorithm is { } algorithm && algorithms.CanSign(key, algorithm) && signer.CanSign(key));

    private static bool IsUrn(string capability)
        => Uri.TryCreate(capability, UriKind.Absolute, out var parsed) && parsed.Scheme == "urn";

    /// <summary>Whether the decision point's identifier can be published and have the default paths appended.</summary>
    private static bool IsPublishableIdentifier(string identifier)
    {
        if (!Uri.TryCreate(identifier, UriKind.Absolute, out var uri) || identifier.EndsWith('/'))
            return false;

        return uri.Scheme == Uri.UriSchemeHttps && string.IsNullOrEmpty(uri.Query) && string.IsNullOrEmpty(uri.Fragment);
    }
}
