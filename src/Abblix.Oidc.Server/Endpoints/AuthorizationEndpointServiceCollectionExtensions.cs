// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.DependencyInjection;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Implementation;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Endpoints.Authorization;
using Abblix.Oidc.Server.Endpoints.Authorization.Interfaces;
using Abblix.Oidc.Server.Endpoints.Authorization.RequestFetching;
using Abblix.Oidc.Server.Endpoints.PushedAuthorization;
using Abblix.Oidc.Server.Endpoints.PushedAuthorization.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.PushedAuthorization;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using CompositeRequestFetcher = Abblix.Oidc.Server.Endpoints.Authorization.RequestFetching.CompositeRequestFetcher;
using Abblix.Oidc.Server.Features.Telemetry;

namespace Abblix.Oidc.Server.Endpoints;

/// <summary>
/// Registers the authorization endpoint, the request fetchers it reads request objects with, the pushed
/// authorization request (PAR) endpoint and the response builders that answer it.
/// </summary>
public static class AuthorizationEndpointServiceCollectionExtensions
{
    /// <summary>
    /// Adds services and processors for handling authorization requests to the service collection.
    /// </summary>
    /// <remarks>
    /// This setup is crucial for supporting the OAuth 2.0 and OpenID Connect authorization flow,
    /// ensuring that incoming authorization requests are correctly validated and processed.
    /// </remarks>
    /// <param name="services">The <see cref="IServiceCollection"/> to configure.</param>
    /// <returns>The configured <see cref="IServiceCollection"/>.</returns>
    public static IServiceCollection AddAuthorizationEndpoint(this IServiceCollection services)
    {
        services
            .AddAuthorizationRequestFetchers()
            .AddAuthorizationContextValidators();

        services.TryAddScoped<AuthorizationHandler>();
        services.TryAddSingleton<IRedirectUriTrustPolicy, RedirectUriTrustPolicy>();
        services.TryAddScoped<IAuthorizationRequestValidator, AuthorizationRequestValidator>();
        services.AddTelemetryDecorator<IAuthorizationRequestValidator, ObservedAuthorizationRequestValidator>();
        services.TryAddSingleton<IConsentConstraintEnforcer, ConsentConstraintEnforcer>();
        services.TryAddScoped<IAuthorizationRequestProcessor, AuthorizationRequestProcessor>();

        // Single-use PAR (RFC 9126 section 7.3): the request_uri is consumed once a code or token is issued.
        services.Decorate<IAuthorizationRequestProcessor, PushedAuthorizationRequestProcessorDecorator>();
        services.AddTelemetryDecorator<IAuthorizationRequestProcessor, ObservedAuthorizationRequestProcessor>();

        // Response encoding (iss/scope gating + JARM packing) lives in the framework-agnostic core and
        // runs from the handler after the full processing chain. Scoped: it reads per-request issuer state.
        services.TryAddScoped<IAuthorizationResponseEncoder, AuthorizationResponseEncoder>();

        // Only the code flow is registered here; without EnableImplicitFlow() the implicit and hybrid response types
        // are not in the container (OAuth 2.1 deprecates them).
        services.AddAuthorizationResponseProcessor<AuthorizationCodeBuilder>();

        // TryAddAlias keeps a host's own handler.
        services.TryAddAlias<IAuthorizationHandler, AuthorizationHandler>();

        // The decorator fingerprints end users; added here too because this method is public and may be called alone.
        services.TryAddSingleton<CredentialFingerprints>();
        return services.AddTelemetryDecorator<IAuthorizationHandler, ObservedAuthorizationHandler>();
    }

    /// <summary>
    /// Registers authorization request fetchers and related services into the provided IServiceCollection.
    /// This method adds implementations for various authorization request fetchers as singletons, ensuring
    /// that they are efficiently reused throughout the application. It also composes these fetchers into a
    /// composite fetcher to handle different types of authorization requests seamlessly.
    /// </summary>
    /// <param name="services">The IServiceCollection to which the services will be added.</param>
    /// <returns>The updated IServiceCollection with the added authorization request fetchers.</returns>
    public static IServiceCollection AddAuthorizationRequestFetchers(this IServiceCollection services)
    {
        services.TryAddSingleton<IJsonObjectBinder, JsonSerializationBinder>();

        services.TryAddEnumerable([
            ServiceDescriptor.Scoped<IAuthorizationRequestFetcher, PushedRequestFetcher>(),
            ServiceDescriptor.Scoped<IAuthorizationRequestFetcher, RequestUriFetcher>(),
            ServiceDescriptor.Scoped<IAuthorizationRequestFetcher, Authorization.RequestFetching.RequestObjectFetchAdapter>()
        ]);

        return services
            .Compose<IAuthorizationRequestFetcher, CompositeRequestFetcher>();
    }

    /// <summary>
    /// Registers <typeparamref name="TImpl"/> as a Singleton concrete service and aliases the
    /// SAME instance under both <see cref="IAuthorizationResponseBuilder"/> (for response-type
    /// dispatch in the authorization endpoint) and <see cref="IGrantTypeInformer"/> (for
    /// discovery and registration-time gates that aggregate <c>grant_types_supported</c>).
    /// Every <see cref="IAuthorizationResponseBuilder"/> implementation must be registered
    /// through this helper so each processor's declared grant type lands in the
    /// <see cref="IGrantTypeInformer"/> chain without an extra registration step.
    /// </summary>
    /// <typeparam name="TImpl">The concrete response-builder implementation to register.</typeparam>
    /// <param name="services">The <see cref="IServiceCollection"/> to configure.</param>
    /// <param name="lifetime">The service lifetime for the processor and its aliases; defaults to
    /// <see cref="ServiceLifetime.Singleton"/>. Use <see cref="ServiceLifetime.Scoped"/> when the
    /// processor has scoped dependencies, to avoid a captive dependency.</param>
    /// <returns>The configured <see cref="IServiceCollection"/>.</returns>
    public static IServiceCollection AddAuthorizationResponseProcessor<TImpl>(
        this IServiceCollection services,
        ServiceLifetime lifetime = ServiceLifetime.Singleton)
        where TImpl : class, IAuthorizationResponseBuilder
    {
        // The aliases inherit this lifetime, so a builder with scoped dependencies registers Scoped, not captive.
        services.TryAdd(new ServiceDescriptor(typeof(TImpl), typeof(TImpl), lifetime));
        services.TryAddEnumerableAlias<IAuthorizationResponseBuilder, TImpl>();
        services.TryAddEnumerableAlias<IGrantTypeInformer, TImpl>();
        return services;
    }
}
