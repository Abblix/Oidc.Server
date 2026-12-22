// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using Abblix.Jwt;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Abblix.AuthZen.Client;

/// <summary>Registers the client of a decision point.</summary>
public static class AuthZenClientServiceCollectionExtensions
{
    /// <summary>
    /// Registers <see cref="IAuthZenClient"/> and returns its HTTP client for the host to add what the decision
    /// point authenticates it by: the specification leaves that to the deployment (section 11.2).
    /// </summary>
    /// <remarks>
    /// The clients are registered under <see cref="AuthZenDecisionTransport.HttpClientName"/> and
    /// <see cref="AuthZenMetadataTransport.HttpClientName"/>.
    /// </remarks>
    public static IHttpClientBuilder AddAuthZenClient(
        this IServiceCollection services, Action<AuthZenClientOptions> configure)
    {
        services.TryAddSingleton(TimeProvider.System);

        services.AddOptions<AuthZenClientOptions>()
            .Configure(configure)
            .Validate(
                options => options.Endpoints is null != options.PolicyDecisionPoint is null,
                $"{nameof(AuthZenClientOptions)} must set either {nameof(AuthZenClientOptions.PolicyDecisionPoint)} "
                + $"or {nameof(AuthZenClientOptions.Endpoints)}, and not both.")
            .Validate(
                options => options.Endpoints is null or { Evaluation: not null },
                $"{nameof(AuthZenClientOptions)}.{nameof(AuthZenClientOptions.Endpoints)} must name the Access "
                + "Evaluation API.")
            .Validate(
                options => options.MetadataLifetime >= TimeSpan.Zero
                    && options.MetadataLifetime <= AuthZenClientOptions.LongestMetadataLifetime,
                $"{nameof(AuthZenClientOptions)}.{nameof(AuthZenClientOptions.MetadataLifetime)} must be from zero to "
                + $"{AuthZenClientOptions.LongestMetadataLifetime.TotalDays} days.")
            .Validate(
                options => options.PolicyDecisionPoint is not { } identifier || IsIdentifier(identifier, options.AllowHttp),
                $"{nameof(AuthZenClientOptions)}.{nameof(AuthZenClientOptions.PolicyDecisionPoint)} must be an absolute "
                + "https URL without query or fragment (section 9.1.1).")
            .Validate(
                options => options.SignedMetadata is null or { Issuer.Length: > 0, Keys.Count: > 0 },
                $"{nameof(AuthZenClientOptions)}.{nameof(AuthZenClientOptions.SignedMetadata)} must name an issuer and "
                + "at least one of its keys.")
            .Validate(
                options => options.Endpoints?.AreReachable(options.AllowHttp) ?? true,
                $"{nameof(AuthZenClientOptions)}.{nameof(AuthZenClientOptions.Endpoints)} must be absolute https "
                + $"addresses, or http ones with {nameof(AuthZenClientOptions.AllowHttp)}.")
            .Validate(
                options => options.Timeout > TimeSpan.Zero && options.Timeout <= AuthZenClientOptions.LongestTimeout,
                $"{nameof(AuthZenClientOptions)}.{nameof(AuthZenClientOptions.Timeout)} must be positive and at most "
                + $"{AuthZenClientOptions.LongestTimeout}.")
            .ValidateOnStart();

        services.TryAddTransient<IAuthZenClient, AuthZenClient>();

        services.AddJsonWebTokens();
        services.TryAddSingleton<SignedMetadataVerifier>();
        services.TryAddSingleton<MetadataReader>();
        services.TryAddSingleton<IAuthZenDiscovery, AuthZenDiscovery>();
        services.TryAddSingleton<EndpointSource>();
        services.AddHttpClient(AuthZenMetadataTransport.HttpClientName).Guarded();
        return services
            .AddHttpClient<AuthZenExchange>(AuthZenDecisionTransport.HttpClientName)
            .Guarded();
    }

    // A followed redirect turns a 302 answer to the POST into a GET whose answer reads as the decision, and carries a
    // credential header of the host's to the new address. A kept cookie of one caller's answer goes out with the next
    // caller's question. The connection lifetime keeps DNS changes followed. The handler is configured and not
    // replaced, so a proxy or a certificate the host set on it stays.
    private static IHttpClientBuilder Guarded(this IHttpClientBuilder clients)
        => clients
            // AuthZenClientOptions.Timeout is the only deadline.
            .ConfigureHttpClient(http => http.Timeout = Timeout.InfiniteTimeSpan)
            .UseSocketsHttpHandler((handler, _) =>
            {
                handler.AllowAutoRedirect = false;
                handler.UseCookies = false;
                handler.PooledConnectionLifetime = PooledConnectionLifetime;
            });

    private static readonly TimeSpan PooledConnectionLifetime = TimeSpan.FromMinutes(2);

    private static bool IsIdentifier(string identifier, bool allowHttp)
        => AuthZenEndpoints.IsReachable(identifier, allowHttp)
            && identifier.AsSpan().IndexOfAny('?', '#') < 0;
}
