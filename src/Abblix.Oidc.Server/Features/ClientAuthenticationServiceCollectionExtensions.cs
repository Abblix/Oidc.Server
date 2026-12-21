// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Threading.RateLimiting;
using Abblix.DependencyInjection;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Features.ClientAuthentication;
using Abblix.Oidc.Server.Features.RateLimiting;
using Abblix.Oidc.Server.Features.ReplayPrevention;
using Abblix.Oidc.Server.Features.Telemetry;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;

namespace Abblix.Oidc.Server.Features;

/// <summary>
/// Provides extension methods to <see cref="IServiceCollection"/> for configuring client authentication.
/// </summary>
public static class ClientAuthenticationServiceCollectionExtensions
{
    /// <summary>
    /// Registers client authentication services with the provided <see cref="IServiceCollection"/>.
    /// This setup includes various authenticators for supporting different client authentication methods
    /// such as none, client secret post, client secret basic, private key JWT, and potentially others.
    /// It enables the application to handle client authentication according to the OAuth 2.0 and OpenID Connect standards.
    /// </summary>
    /// <param name="services">The <see cref="IServiceCollection"/> to add the client authentication services to.</param>
    /// <returns>The <see cref="IServiceCollection"/> so that additional calls can be chained.</returns>
    public static IServiceCollection AddClientAuthentication(this IServiceCollection services)
    {
        // A try-each composite, not keyed DI: the method is registration, not in the request, so each authenticator
        // picks its own credential form. More than one credential is refused (RFC 6749 section 2.3).
        services.TryAddEnumerable([
            ServiceDescriptor.Singleton<IClientAuthenticator, NoneClientAuthenticator>(),
            ServiceDescriptor.Singleton<IClientAuthenticator, ClientSecretPostAuthenticator>(),
            ServiceDescriptor.Singleton<IClientAuthenticator, ClientSecretBasicAuthenticator>(),
            ServiceDescriptor.Singleton<IClientAuthenticator, ClientSecretJwtAuthenticator>(),
            ServiceDescriptor.Singleton<IClientAuthenticator, PrivateKeyJwtAuthenticator>(),
            // mTLS self-signed client authentication per RFC 8705
            ServiceDescriptor.Singleton<IClientAuthenticator, TlsClientAuthenticator>(),
            // mTLS metadata-driven subject/SAN matching (tls_client_auth)
            ServiceDescriptor.Singleton<IClientAuthenticator, TlsMetadataClientAuthenticator>()
        ]);

        // Assertion authenticators record jti values, so replay prevention is added even without DPoP or JWT Bearer.
        services.AddReplayPrevention();

        services.Compose<IClientAuthenticator, CompositeClientAuthenticator>();

        // Sees every client whichever credential form got it through. The configuration paths cannot: a client
        // registered dynamically before a profile was turned on lives in the store and is re-read by nobody.
        services.Decorate<IClientAuthenticator, SecurityProfileClientAuthenticator>();

        services.TryAddSingleton<AuthenticationFailureBudget>();
        services.TryAddSingleton<UnnamedSourceNotice>();

        // A host that registers its own limiter for one tenant's budget keeps it - and then the budget is live
        // whatever the settings say, including while they say to count nothing.
        services.AddTenantRateLimiter<string>(
            CallerRateLimiters.AuthenticationFailures,
            serviceProvider => CallerRateLimiters.Create(
                serviceProvider.GetRequiredService<IOptions<OidcOptions>>().Value.AuthenticationFailureLimit));

        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IValidateOptions<OidcOptions>, CallerRateLimitOptionsValidator>());

        // Throttling outermost, so a source over its failure budget is refused before any signature is verified.
        return services
            .AddTelemetryDecorator<IClientAuthenticator, ObservedClientAuthenticator>()
            .Decorate<IClientAuthenticator, ThrottledClientAuthenticator>();
    }
}
