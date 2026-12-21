// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints;
using Abblix.Oidc.Server.Endpoints.Token.Grants;
using Abblix.Oidc.Server.Features.BackChannelAuthentication;
using Abblix.Oidc.Server.Features.BackChannelAuthentication.AuthenticationNotifiers;
using Abblix.Oidc.Server.Features.BackChannelAuthentication.GrantProcessors;
using Abblix.Oidc.Server.Features.BackChannelAuthentication.Interfaces;
using Abblix.Oidc.Server.Features.SecureHttpFetch;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Abblix.Oidc.Server.Features;

/// <summary>
/// Provides extension methods to <see cref="IServiceCollection"/> for configuring
/// Client-Initiated Backchannel Authentication.
/// </summary>
public static class BackChannelAuthenticationServiceCollectionExtensions
{
    /// <summary>
    /// Opts the server into Client-Initiated Backchannel Authentication (CIBA). This single call registers the
    /// CIBA feature services, the CIBA grant handler, the backchannel endpoint services and re-enables the
    /// <see cref="OidcEndpoints.BackChannelAuthentication"/> flag, which is off in the default
    /// <see cref="OidcOptions.EnabledEndpoints"/>. A server that never calls this method exposes no backchannel
    /// endpoint and runs no CIBA grant.
    /// </summary>
    /// <remarks>
    /// Call this <b>before</b> <c>AddOidcCore</c>/<c>AddOidcServices</c>: the CIBA grant handler must be
    /// registered before <c>AddAuthorizationGrants()</c> composes the grant handlers at the end of
    /// <c>AddOidcCore</c>, otherwise it is registered beside the composite and the token endpoint resolves the
    /// wrong single <c>IAuthorizationGrantHandler</c>.
    /// </remarks>
    /// <param name="services">The <see cref="IServiceCollection"/> to configure.</param>
    /// <returns>The configured <see cref="IServiceCollection"/>.</returns>
    public static IServiceCollection AddBackChannelAuthentication(this IServiceCollection services)
    {
        services.TryAddSingleton<IUserDeviceAuthenticationHandler, UserDeviceAuthenticationHandlerStub>();
        services.TryAddSingleton<IAuthenticationRequestIdGenerator, AuthenticationRequestIdGenerator>();
        services.TryAddSingleton<IBackChannelRequestStorage, BackChannelRequestStorage>();
        services.TryAddSingleton<INotificationDeliveryService, HttpNotificationDeliveryService>();

        services.TryAddKeyedScoped<AuthenticationCompletionHandler, PollModeCompletionHandler>(
            BackchannelTokenDeliveryModes.Poll);
        services.TryAddKeyedScoped<AuthenticationCompletionHandler, PingModeCompletionHandler>(
            BackchannelTokenDeliveryModes.Ping);
        // Push issues the tokens itself, so it takes the processor that spends what they redeem, not the registered
        // one alone, as the token endpoint does.
        services.TryAddKeyedScopedIssuingThroughRedemption<AuthenticationCompletionHandler, PushModeCompletionHandler>(
            BackchannelTokenDeliveryModes.Push);

        services.TryAddScoped<IAuthenticationCompletionHandler, AuthenticationCompletionRouter>();

        services.TryAddKeyedSingleton<IBackChannelGrantProcessor, PollModeGrantProcessor>(
            BackchannelTokenDeliveryModes.Poll);
        services.TryAddKeyedSingleton<IBackChannelGrantProcessor, PingModeGrantProcessor>(
            BackchannelTokenDeliveryModes.Ping);
        services.TryAddKeyedSingleton<IBackChannelGrantProcessor, PushModeGrantProcessor>(
            BackchannelTokenDeliveryModes.Push);

        // The long-polling status notifier, which the poll and ping completion handlers require
        services.TryAddSingleton<IBackChannelLongPollingService>(sp =>
        {
            // Registered even with long polling off: a factory returning null would break the container's non-null
            // contract for every consumer.
            return ActivatorUtilities.CreateInstance<InMemoryLongPollingService>(sp);
        });

        services.AddOptions<HttpClientFactoryOptions>(BackChannelNotificationTransport.HttpClientName)
            .Configure<IOptions<OidcOptions>>((httpOptions, oidcOptions) =>
            {
                httpOptions.HandlerLifetime =
                    oidcOptions.Value.BackChannelAuthentication.NotificationHttpClientHandlerLifetime;
            });

        // A client-supplied URL, so it goes through the SSRF-validating handler with a bounded timeout.
        services.AddSsrfHttpClient(BackChannelNotificationTransport.HttpClientName, (serviceProvider, client) =>
        {
            client.Timeout = serviceProvider.GetRequiredService<IOptions<OidcOptions>>()
                .Value.BackChannelAuthentication.NotificationHttpClientTimeout;
        });

        services.TryAddSingleton<BackChannelGrantRedeemer>();
        services.AddAuthorizationGrant<BackChannelAuthenticationGrantHandler>();

        // The single opt-in: EnabledEndpoints defaults to Base (CIBA off), so without this call nothing CIBA is
        // registered or advertised.
        services.AddBackChannelAuthenticationEndpoint();
        services.PostConfigure<OidcOptions>(
            options => options.EnabledEndpoints |= OidcEndpoints.BackChannelAuthentication);
        services.Configure<EndpointRegistrationMarker>(m => m.Registered |= OidcEndpoints.BackChannelAuthentication);

        return services;
    }
}
