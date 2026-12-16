// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Abblix.Jwt.ExternalKeys;

/// <summary>
/// Registers the contracts consumers read the key ring by.
/// </summary>
internal static class KeyRingContractsServiceCollectionExtensions
{
    /// <summary>
    /// Registers <see cref="IKeyRings"/> and <see cref="IKeyRing"/> over the one registry of rings.
    /// </summary>
    /// <param name="services">The service collection to add to.</param>
    internal static IServiceCollection AddKeyRingContracts(this IServiceCollection services)
    {
        // Every contract reads the one registry of rings: a ring built elsewhere would be a second ring, kept current
        // while consumers read the other.
        services.TryAddSingleton<IKeyRings, KeyRings>();
        services.TryAddSingleton<IKeyRing>(serviceProvider =>
            serviceProvider.GetRequiredService<KeyRingRegistry>().Ring(KeyRingOptions.DefaultPartition));
        return services;
    }
}
