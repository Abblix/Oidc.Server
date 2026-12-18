// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using Abblix.DependencyInjection;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Abblix.Jwt.ExternalKeys;

/// <summary>
/// Registers what the key ring is set up with and the registry of its rings.
/// </summary>
internal static class KeyRingSetupServiceCollectionExtensions
{
    /// <summary>
    /// Registers the setup of the key ring <paramref name="builder"/> holds the policy of, the factory of its rings
    /// and the registry holding them.
    /// </summary>
    /// <param name="services">The service collection to add to.</param>
    /// <param name="builder">The builder holding the ring's policy.</param>
    internal static IServiceCollection AddKeyRingSetup(this IServiceCollection services, MintedKeysBuilder builder)
    {
        // A factory, so calls chained after AddKeyRing still reach the ring. The store is resolved only here, leaving a
        // missing one to the startup validation rather than the container's own.
        services.TryAddSingleton(builder);
        services.TryAddSingleton(
            serviceProvider => new KeyRingSetup(
                serviceProvider.GetRequiredService<MintedKeysBuilder>().Policy,
                serviceProvider.GetService<IKeyRingPartitions>() ??
                serviceProvider.CreateService<OptionsKeyRingPartitions>(),
                serviceProvider.GetRequiredService<IKeyRingStore>()));

        services.TryAddSingleton(
            serviceProvider =>
            {
                var setup = serviceProvider.GetRequiredService<KeyRingSetup>();
                return new KeyRingFactory(
                    serviceProvider,
                    setup.Policy,
                    setup.Store,
                    serviceProvider.GetRequiredService<KeyRingStartupCheck>());
            });

        services.TryAddSingleton<KeyRingRegistry>();
        return services;
    }
}
