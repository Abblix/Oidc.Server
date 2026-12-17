// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.DependencyInjection;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Endpoints.Token.Validation;
using Abblix.Oidc.Server.Endpoints.Token;
using Abblix.Oidc.Server.Features.Telemetry;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.DependencyInjection;

namespace Abblix.Oidc.Server.Endpoints;

/// <summary>
/// Registers the token endpoint and the validation pipeline every token request passes through.
/// </summary>
public static class TokenEndpointServiceCollectionExtensions
{
    /// <summary>
    /// Adds services for validating and processing token requests according to OAuth 2.0 and OpenID Connect
    /// standards. This setup supports various grant types, ensuring that token requests are handled securely and
    /// efficiently, facilitating the issuance of access tokens, refresh tokens, and ID tokens to clients.
    /// </summary>
    /// <param name="services">The <see cref="IServiceCollection"/> to configure.</param>
    /// <returns>The configured <see cref="IServiceCollection"/>.</returns>
    public static IServiceCollection AddTokenEndpoint(this IServiceCollection services)
    {
        services
            .AddJwtBearerGrant()
            .AddAuthorizationCodeGrant()
            .AddRefreshTokenGrant()
            .AddClientCredentialsGrant()
            // Token exchange is opt-in (AddTokenExchangeGrant), so discovery does not advertise delegation a host never
            // intends. AddOidcCore calls AddAuthorizationGrants after all handlers.
            .AddTokenContextValidators();

         services.TryAddScoped<ITokenAuthorizationContextEvaluator, TokenAuthorizationContextEvaluator>();

         // The handler issues through the spending processor, which wraps whatever ITokenRequestProcessor is registered
         // last, so the registration order of a host's own processor cannot drop the spending.
         services.TryAddScopedIssuingThroughRedemption<ITokenHandler, TokenHandler>();
         services.AddTelemetryDecorator<ITokenHandler, ObservedTokenHandler>();
         services.TryAddScoped<ITokenRequestValidator, TokenRequestValidator>();
         services.AddTelemetryDecorator<ITokenRequestValidator, ObservedTokenRequestValidator>();
         services.TryAddScoped<ITokenRequestProcessor, TokenRequestProcessor>();
         services.AddTelemetryDecorator<ITokenRequestProcessor, ObservedTokenRequestProcessor>();
         services.AddTelemetryDecorator<ITokenRequestProcessor, MeasuredTokenRequestProcessor>();

         return services;
    }

    /// <summary>
    /// Registers a caller of <see cref="ITokenRequestProcessor"/> built over the processor that spends what a request
    /// redeems once the registered processor has issued the tokens.
    /// </summary>
    /// <remarks>
    /// The caller is handed <see cref="RedeemingTokenRequestProcessor"/> in place of the registered processor, which that
    /// one wraps, so the registration order of a host's own <see cref="ITokenRequestProcessor"/> cannot drop the spending.
    /// </remarks>
    internal static IServiceCollection TryAddScopedIssuingThroughRedemption<TService, TImplementation>(
        this IServiceCollection services)
        where TService : class
        where TImplementation : class, TService
    {
        services.TryAddScoped<RedeemingTokenRequestProcessor>();
        services.TryAddScoped<TService>(provider => ActivatorUtilities.CreateInstance<TImplementation>(
            provider, provider.GetRequiredService<RedeemingTokenRequestProcessor>()));
        return services;
    }

    /// <summary>
    /// The keyed counterpart of <see cref="TryAddScopedIssuingThroughRedemption{TService,TImplementation}"/>.
    /// </summary>
    internal static IServiceCollection TryAddKeyedScopedIssuingThroughRedemption<TService, TImplementation>(
        this IServiceCollection services,
        object key)
        where TService : class
        where TImplementation : class, TService
    {
        services.TryAddScoped<RedeemingTokenRequestProcessor>();
        services.TryAddKeyedScoped<TService>(key, (provider, _) => ActivatorUtilities.CreateInstance<TImplementation>(
            provider, provider.GetRequiredService<RedeemingTokenRequestProcessor>()));
        return services;
    }

    /// <summary>
    /// Configures and registers a composite of token context validators into the service collection.
    /// This method sets up a sequence of validators that perform various checks on token requests,
    /// ensuring they comply with the necessary criteria before a token can be issued.
    /// </summary>
    /// <param name="services">The service collection to which the token context validators will be added.</param>
    /// <returns>The modified service collection with the registered token context validators.</returns>
    public static IServiceCollection AddTokenContextValidators(this IServiceCollection services)
    {
        // Order is load-bearing. Nothing here spends a single-use credential: the processor decorators do, after
        // issuing, so a refusal here leaves it for the corrected request.
        services.TryAddEnumerable([
            // First: later validators read its client (RequireDPoP, served scope), so a failed authentication answers
            // invalid_client before any target error.
            ServiceDescriptor.Singleton<ITokenContextValidator, Token.Validation.ClientValidator>(),
            // What refuses without the grant runs before it: resolving a password grant charges a sign-in, which a
            // correctable request must not.
            ServiceDescriptor.Singleton<ITokenContextValidator, Token.Validation.ResourceValidator>(),
            ServiceDescriptor.Singleton<ITokenContextValidator, Token.Validation.ScopeValidator>(),
            ServiceDescriptor.Singleton<ITokenContextValidator, DPoPTokenEndpointValidator>(),
            // The validators below read the grant it resolves.
            ServiceDescriptor.Singleton<ITokenContextValidator, AuthorizationGrantValidator>(),
            // First of them, so a resource outside the grant is refused as not granted rather than counted or judged.
            ServiceDescriptor.Singleton<ITokenContextValidator, Token.Validation.GrantNarrowingValidator>(),
            ServiceDescriptor.Singleton<ITokenContextValidator, Token.Validation.GrantedScopeValidator>(),
            ServiceDescriptor.Singleton<ITokenContextValidator, Token.Validation.SingleResourceValidator>(),
            ServiceDescriptor.Singleton<ITokenContextValidator, Token.Validation.AllowedResourceValidator>(),
            ServiceDescriptor.Singleton<ITokenContextValidator, Token.Validation.RevokedSessionValidator>(),
            ServiceDescriptor.Singleton<ITokenContextValidator, DPoPBindingValidator>()
        ]);
        return services.Compose<ITokenContextValidator, TokenContextValidatorComposite>();
    }
}
