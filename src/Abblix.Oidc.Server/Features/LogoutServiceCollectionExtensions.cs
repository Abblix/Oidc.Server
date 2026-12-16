// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.DependencyInjection;
using Abblix.Oidc.Server.Features.LogoutNotification;
using Abblix.Oidc.Server.Features.SecureHttpFetch;
using Abblix.Oidc.Server.Features.Tokens;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;

namespace Abblix.Oidc.Server.Features;

/// <summary>
/// Provides extension methods to <see cref="IServiceCollection"/> for configuring logout notification and its channels.
/// </summary>
public static class LogoutServiceCollectionExtensions
{
    /// <summary>
    /// Configures the logout notification machinery and composes whatever logout channels the host has chosen
    /// into a single notifier. The channels themselves are opt-in: a host serves front-channel logout by calling
    /// <see cref="AddFrontChannelLogout"/> and back-channel logout by calling <see cref="AddBackChannelLogout"/>,
    /// at any point before the provider is built.
    /// </summary>
    /// <param name="services">The <see cref="IServiceCollection"/> to add the logout notification services to.</param>
    /// <returns>The <see cref="IServiceCollection"/> so that additional calls can be chained.</returns>
    /// <remarks>
    /// A deployment that chooses neither channel notifies nobody on logout and advertises neither channel in its
    /// discovery document, which is what such a deployment does. Registering both channels here instead would
    /// decide that for every host: the composite reports a channel as supported when any member supports it, and
    /// the configuration endpoint publishes that as <c>frontchannel_logout_supported</c> and
    /// <c>backchannel_logout_supported</c>, so every provider would announce channels its operator never asked
    /// for, and back-channel logout carries an outbound HTTP client with it.
    /// </remarks>
    public static IServiceCollection AddLogoutNotification(this IServiceCollection services)
    {
        services.TryAddScoped<ISessionLogoutNotifier, SessionLogoutNotifier>();
        services.TryAddScoped<IAuthSessionTerminator, AuthSessionTerminator>();
        services.TryAddSingleton<ILogoutConfirmationStore, LogoutConfirmationStore>();

        // Registered here, not with front channel: the end-session formatter depends on it on every host, and with no
        // front-channel notifier it renders nothing.
        services.TryAddSingleton<IFrontChannelLogoutService, FrontChannelLogoutService>();

        // The family keeps a member, or an empty one fails to resolve. Scoped, as a composite takes its shortest member
        // lifetime and would refuse a scoped channel added later.
        services.Decompose<ILogoutNotifier>()
            .AddLast(ServiceDescriptor.Scoped<ILogoutNotifier, NoLogoutNotifier>());

        return services.Compose<ILogoutNotifier, CompositeLogoutNotifier>();
    }

    /// <summary>
    /// Adds the necessary services for back-channel logout functionality to the specified <see cref="IServiceCollection"/>.
    /// </summary>
    public static IServiceCollection AddBackChannelLogout(this IServiceCollection services)
    {
        // The family may already be composed: TryAddEnumerable would land beside the composite and win the singular
        // resolve, silently dropping the other channel.
        services.Decompose<ILogoutNotifier>()
            .AddLast(ServiceDescriptor.Scoped<ILogoutNotifier, BackChannelLogoutNotifier>());
        services.TryAddSingleton<ILogoutTokenService, LogoutTokenService>();
        // A client-supplied URL, so it goes through the SSRF-validating handler with a bounded timeout.
        return services
            .AddSsrfHttpClient<ILogoutTokenSender, BackChannelLogoutTokenSender>((serviceProvider, client) =>
            {
                client.Timeout = serviceProvider.GetRequiredService<IOptions<SecureHttpFetchOptions>>()
                    .Value.RequestTimeout;
            })
            .Services;
    }

    /// <summary>
    /// Adds the necessary services for front-channel logout functionality to the specified <see cref="IServiceCollection"/>.
    /// Front-channel logout is typically used for web-based applications where the logout request is sent directly from
    /// the user's browser to the identity provider and other logged-in services.
    /// </summary>
    public static IServiceCollection AddFrontChannelLogout(this IServiceCollection services)
    {
        services.Decompose<ILogoutNotifier>()
            .AddLast(ServiceDescriptor.Scoped<ILogoutNotifier, FrontChannelLogoutNotifier>());
        return services;
    }
}
