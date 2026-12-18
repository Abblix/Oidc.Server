// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.DependencyInjection;
using Abblix.SharedSignals.Telemetry;
using Abblix.SharedSignals.Transmitter;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Abblix.SharedSignals.Infrastructure;

/// <summary>
/// Wires the transmitter role into a host's service collection, on top of the Security Events core
/// the host has already wired. Every registration here lets a host pre-registration win: the
/// extensions supply defaults, never overrides.
/// </summary>
public static class TransmitterServiceCollectionExtensions
{
    /// <summary>
    /// Registers the transmitter role: the in-memory stream store and outbox as replaceable
    /// defaults, the dispatcher, the management service, the poll endpoint handler, and the
    /// push sender as a typed HTTP client.
    /// </summary>
    /// <param name="services">The service collection.</param>
    /// <param name="options">
    /// The deployment's one-time decisions; registered as the shared instance, so a host
    /// pre-registering its own <see cref="SharedSignalsTransmitterOptions"/> wins.</param>
    public static IServiceCollection AddSharedSignalsTransmitter(
        this IServiceCollection services,
        SharedSignalsTransmitterOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        SharedSignalsRegistration.RequireSecurityEvents(services, nameof(AddSharedSignalsTransmitter));

        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton(options);
        services.AddSharedSignalsEventTypes();
        services.TryAddSingleton<IStreamStore, InMemoryStreamStore>();
        services.TryAddSingleton<IEventOutbox, InMemoryEventOutbox>();

        // Every instance sweeps, so a lease decides who delivers a stream. The default spans one process; the Redis
        // delivery lease spans instances.
        services.TryAddSingleton<IDeliveryLease, ProcessLocalDeliveryLease>();

        // One identity for SETs, created streams and discovery, or a receiver applying SSF 1.0 section 7.2.2 would
        // refuse every token.
        services.TryAddSingleton<ITransmitterIdentity, OptionsTransmitterIdentity>();
        services.AddMetrics();
        services.TryAddSingleton<SharedSignalsInstruments>();

        // Built through the factory so the sharing policy stays optional: a host that registered none runs
        // without one.
        services.TryAddSingleton(provider => provider.CreateService<EventDispatcher>());
        services.TryAddSingleton(provider => provider.CreateService<QueuedEventSigner>());

        // A singleton because the address is declared once, at startup, by whatever maps the poll
        // route, and read afterwards by everything that mints a stream.
        services.TryAddSingleton<TransmitterRoutes>();
        services.TryAddSingleton<PollEndpointLocator>();
        services.TryAddSingleton<ManagementEndpointLocator>();

        services.TryAddSingleton<StreamManagementService>();
        services.TryAddSingleton<PollEndpointHandler>();

        // A delivery address is outside input, so the handler holds the connection to the policy (no redirects or
        // rebinding). Built here, or any host registration could fill the resolution delegate.
        services.TryAddSingleton(serviceProvider => new ReceiverAddressPolicy(
            serviceProvider.GetRequiredService<SharedSignalsTransmitterOptions>()));
        services.TryAddTransient<ReceiverAddressValidatingHandler>();

        OutboundProxyStartupCheck.Register(services);
        services
            .AddHttpClient<PushDeliverySender>()
            .ConfigurePrimaryHttpMessageHandler<ReceiverAddressValidatingHandler>();
        services.TryAddSingleton<IPushDeliverySweep, PushDeliverySweep>();

        // Without a sweeper events pile up silently. A null interval opts out, read in the scheduler, as a host's own
        // options instance may differ from the argument.
        services.AddHostedService<PushDeliveryScheduler>();

        return services;
    }
}
