// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using Abblix.Jwt;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;

namespace Abblix.AuthZen.Client;

/// <summary>Registers the clients of decision points.</summary>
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
    /// <exception cref="InvalidOperationException">The unnamed client is already registered.</exception>
    public static IHttpClientBuilder AddAuthZenClient(
        this IServiceCollection services, Action<AuthZenClientOptions> configure)
        => services.Register(null, configure);

    /// <summary>
    /// Registers a client of one more decision point, with its own options, metadata and HTTP clients, and returns
    /// the HTTP client that asks it for decisions.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The client is resolved by key only, as <c>[FromKeyedServices(name)] IAuthZenClient</c>, and so is its
    /// <see cref="IAuthZenDiscovery"/>: a plain <see cref="IAuthZenClient"/> is not added.
    /// </para>
    /// <para>
    /// The name is also the name of its <see cref="AuthZenClientOptions"/>, so
    /// <c>services.AddOptions&lt;AuthZenClientOptions&gt;(name)</c> reaches the same options, to fill them from the
    /// container for instance. The HTTP clients are registered under
    /// <see cref="AuthZenDecisionTransport.HttpClientNameFor"/> and
    /// <see cref="AuthZenMetadataTransport.HttpClientNameFor"/>.
    /// </para>
    /// </remarks>
    /// <exception cref="ArgumentException">The name is null or empty.</exception>
    /// <exception cref="InvalidOperationException">A client of this name is already registered.</exception>
    public static IHttpClientBuilder AddAuthZenClient(
        this IServiceCollection services, string name, Action<AuthZenClientOptions> configure)
    {
        ArgumentException.ThrowIfNullOrEmpty(name);
        return services.Register(name, configure);
    }

    // The unnamed client is the one whose name is null: a null service key registers a service without a key, so both
    // forms are made here, and the unnamed one asks nothing of a container that has no keyed services.
    private static IHttpClientBuilder Register(
        this IServiceCollection services, string? name, Action<AuthZenClientOptions> configure)
    {
        var optionsName = name ?? Options.DefaultName;
        if (services.Any(descriptor => !descriptor.IsKeyedService
            && descriptor.ImplementationInstance is Registration registration
            && registration.Name == optionsName))
        {
            throw new InvalidOperationException(name is null
                ? "The unnamed AuthZEN client is already registered."
                : $"The AuthZEN client '{name}' is already registered.");
        }

        services.AddSingleton(new Registration(optionsName));
        services.AddValidatedOptions(name, configure);

        services.TryAddSingleton(TimeProvider.System);
        services.AddJsonWebTokens();
        services.TryAddSingleton<SignedMetadataVerifier>();

        var decisionClientName = name is null
            ? AuthZenDecisionTransport.HttpClientName
            : AuthZenDecisionTransport.HttpClientNameFor(name);
        var metadataClientName = name is null
            ? AuthZenMetadataTransport.HttpClientName
            : AuthZenMetadataTransport.HttpClientNameFor(name);

        services.AddKeyedSingleton<AuthZenClientSettings>(name, (provider, _) => new AuthZenClientSettings(
            provider.GetRequiredService<IOptionsMonitor<AuthZenClientOptions>>().Get(optionsName),
            decisionClientName,
            metadataClientName));

        services.TryAddKeyedSingleton<IAuthZenDiscovery>(name, (provider, _) =>
        {
            var settings = provider.Of<AuthZenClientSettings>(name);
            return new AuthZenDiscovery(
                provider.GetRequiredService<IHttpClientFactory>(),
                new MetadataReader(provider.GetRequiredService<SignedMetadataVerifier>(), settings.Options),
                settings,
                provider.GetRequiredService<TimeProvider>());
        });

        services.TryAddKeyedSingleton<IAuthZenClient>(name, (provider, _) =>
        {
            var settings = provider.Of<AuthZenClientSettings>(name);
            return new AuthZenClient(new AuthZenExchange(
                provider.GetRequiredService<IHttpClientFactory>(),
                settings,
                new EndpointSource(provider.Of<IAuthZenDiscovery>(name), settings.Options),
                provider.GetRequiredService<TimeProvider>()));
        });

        services.AddGuardedHttpClient(metadataClientName);
        return services.AddGuardedHttpClient(decisionClientName);
    }

    private static T Of<T>(this IServiceProvider provider, string? name) where T : notnull
        => name is null ? provider.GetRequiredService<T>() : provider.GetRequiredKeyedService<T>(name);

    // A followed redirect turns a 302 answer to the POST into a GET whose answer reads as the decision, and carries a
    // credential header of the host's to the new address. A kept cookie of one caller's answer goes out with the next
    // caller's question. The connection lifetime keeps DNS changes followed. The handler is configured and not
    // replaced, so a proxy or a certificate the host set on it stays.
    private static IHttpClientBuilder AddGuardedHttpClient(this IServiceCollection services, string httpClientName)
        => services
            // AuthZenClientOptions.Timeout is the only deadline.
            .AddHttpClient(httpClientName, http => http.Timeout = Timeout.InfiniteTimeSpan)
            .UseSocketsHttpHandler((handler, _) =>
            {
                handler.AllowAutoRedirect = false;
                handler.UseCookies = false;
                handler.PooledConnectionLifetime = PooledConnectionLifetime;
            });

    private static readonly TimeSpan PooledConnectionLifetime = TimeSpan.FromMinutes(2);

    private static void AddValidatedOptions(
        this IServiceCollection services, string? name, Action<AuthZenClientOptions> configure)
    {
        // The framework's exception does not say whose options failed.
        var client = name is null ? string.Empty : $"The AuthZEN client '{name}': ";

        services.AddOptions<AuthZenClientOptions>(name ?? Options.DefaultName)
            .Configure(configure)
            .Validate(
                options => options.Endpoints is null != options.PolicyDecisionPoint is null,
                $"{client}{nameof(AuthZenClientOptions)} must set either "
                + $"{nameof(AuthZenClientOptions.PolicyDecisionPoint)} or {nameof(AuthZenClientOptions.Endpoints)}, "
                + "and not both.")
            .Validate(
                options => options.Endpoints is null or { Evaluation: not null },
                $"{client}{nameof(AuthZenClientOptions)}.{nameof(AuthZenClientOptions.Endpoints)} must name the "
                + "Access Evaluation API.")
            .Validate(
                options => options.MetadataLifetime >= TimeSpan.Zero
                    && options.MetadataLifetime <= AuthZenClientOptions.LongestMetadataLifetime,
                $"{client}{nameof(AuthZenClientOptions)}.{nameof(AuthZenClientOptions.MetadataLifetime)} must be from "
                + $"zero to {AuthZenClientOptions.LongestMetadataLifetime.TotalDays} days.")
            .Validate(
                options => options.PolicyDecisionPoint is not { } identifier || IsIdentifier(identifier, options.AllowHttp),
                $"{client}{nameof(AuthZenClientOptions)}.{nameof(AuthZenClientOptions.PolicyDecisionPoint)} must be an "
                + "absolute https URL without query or fragment (section 9.1.1).")
            .Validate(
                options => options.SignedMetadata is null or { Issuer.Length: > 0, Keys.Count: > 0 },
                $"{client}{nameof(AuthZenClientOptions)}.{nameof(AuthZenClientOptions.SignedMetadata)} must name an "
                + "issuer and at least one of its keys.")
            .Validate(
                options => options.Endpoints?.AreReachable(options.AllowHttp) ?? true,
                $"{client}{nameof(AuthZenClientOptions)}.{nameof(AuthZenClientOptions.Endpoints)} must be absolute "
                + $"https addresses, or http ones with {nameof(AuthZenClientOptions.AllowHttp)}.")
            .Validate(
                options => options.Timeout > TimeSpan.Zero && options.Timeout <= AuthZenClientOptions.LongestTimeout,
                $"{client}{nameof(AuthZenClientOptions)}.{nameof(AuthZenClientOptions.Timeout)} must be positive and "
                + $"at most {AuthZenClientOptions.LongestTimeout}.")
            .ValidateOnStart();
    }

    private static bool IsIdentifier(string identifier, bool allowHttp)
        => AuthZenEndpoints.IsReachable(identifier, allowHttp)
            && identifier.AsSpan().IndexOfAny('?', '#') < 0;

    // Says that a client of this name is registered; the services it added may be the host's own or replaced.
    private sealed record Registration(string Name);
}
