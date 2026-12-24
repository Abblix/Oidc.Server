// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.SharedSignals.Infrastructure;
using Abblix.SharedSignals.Transmitter;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using StackExchange.Redis;

namespace Abblix.SharedSignals.Redis;

/// <summary>
/// Wires the Redis-native transmitter storage - the event outbox and the stream registry - into a
/// host's service collection.
/// </summary>
public static class ServiceCollectionExtensions
{
    /// <summary>
    /// Puts the transmitter's outbox on Redis's own structures - the choice for a transmitter
    /// that scales beyond one replica, where a whole-queue-as-one-value outbox loses concurrent
    /// mutations. The host registers its <c>IConnectionMultiplexer</c>; this call, like its
    /// distributed-cache sibling, uses Replace so the explicit choice wins in any order
    /// relative to the role registration.
    /// </summary>
    /// <param name="services">The service collection.</param>
    /// <param name="options">
    /// What the queue may keep, and for how long; the defaults apply when it is omitted. Registered
    /// with TryAdd, so a host pre-registering its own wins.
    /// </param>
    public static IServiceCollection AddSharedSignalsRedisOutbox(
        this IServiceCollection services, RedisOutboxOptions? options = null)
    {
        services.TryAddSingleton(options ?? new RedisOutboxOptions());
        services.Replace(ServiceDescriptor.Singleton<IEventOutbox, RedisEventOutbox>());
        return services;
    }

    /// <summary>
    /// Puts the transmitter's stream registrations on a Redis hash - the durable store for a
    /// transmitter whose streams must outlive its process without a database of its own. The host
    /// registers its <c>IConnectionMultiplexer</c>; this call uses Replace for the same reason as the
    /// outbox above: it IS the host's explicit choice of store and wins in any registration order.
    /// </summary>
    /// <remarks>
    /// A transmitter serving tenants keeps each tenant's streams on a hash of the tenant's own. A store the host
    /// wraps around this one implements <see cref="IPartitionedStreamStore"/> and returns the inner store's
    /// partition wrapped, or the server does not start, since the tenants' streams kept in partitions would not be
    /// found through it.
    /// </remarks>
    /// <param name="services">The service collection.</param>
    public static IServiceCollection AddSharedSignalsRedisStreamStore(this IServiceCollection services)
    {
        services.Replace(ServiceDescriptor.Singleton<IStreamStore>(CreateStreamStore));
        services.TryAddSingleton(new PartitionedStreamStoreRegistration(typeof(RedisStreamStore)));
        return services;
    }

    /// <summary>
    /// Puts the push delivery claim on Redis, which is what stops several transmitter instances
    /// from delivering one stream's queue to its receiver several times over. A deployment running
    /// more than one instance needs this call: the default claim reaches only inside a process, so
    /// without it every instance believes it holds every stream.
    /// </summary>
    /// <remarks>
    /// Replace for the same reason as its siblings above - it IS the host's explicit choice and
    /// wins in any order relative to the role registration.
    /// </remarks>
    /// <param name="services">The service collection.</param>
    public static IServiceCollection AddSharedSignalsRedisDeliveryLease(this IServiceCollection services)
    {
        services.Replace(ServiceDescriptor.Singleton<IDeliveryLease, RedisDeliveryLease>());
        return services;
    }

    /// <summary>
    /// Declares the transmitter's stream set as configuration and reconciles it into Redis, so the
    /// half of a stream its RECEIVER owns - the status it set, the subjects it added and removed,
    /// when it last asked for verification - is shared by every instance instead of living in the
    /// memory of whichever one took the request.
    /// </summary>
    /// <remarks>
    /// The file stays the truth about what a stream IS: on startup each declaration is written
    /// over what Redis holds, keeping the receiver's half, and a stream Redis holds that the file
    /// no longer declares is dropped. So editing configuration reaches every instance at its next
    /// start, and a pause reaches them all at once.
    /// </remarks>
    /// <param name="services">The service collection.</param>
    /// <param name="streams">The declared streams.</param>
    public static IServiceCollection AddSharedSignalsRedisConfiguredStreams(
        this IServiceCollection services,
        IReadOnlyList<ConfiguredStream> streams)
    {
        services.TryAddSingleton<ITransmitterIdentity, OptionsTransmitterIdentity>();
        return services.AddSharedSignalsConfiguredStreams(streams, CreateStreamStore);
    }

    // The container fills only a public constructor, which carries no logger.
    private static RedisStreamStore CreateStreamStore(IServiceProvider provider) => new(
        provider.GetService<ILogger<RedisStreamStore>>() ?? NullLogger<RedisStreamStore>.Instance,
        provider.GetRequiredService<IConnectionMultiplexer>(),
        provider.GetRequiredService<SharedSignalsTransmitterOptions>());
}
