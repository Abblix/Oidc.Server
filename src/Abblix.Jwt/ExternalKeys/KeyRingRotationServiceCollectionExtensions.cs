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
/// Registers the rotation of the key ring off the schedule.
/// </summary>
internal static class KeyRingRotationServiceCollectionExtensions
{
    /// <summary>
    /// Registers the rotation of the rings of partitions, and of the ring of one.
    /// </summary>
    /// <param name="services">The service collection to add to.</param>
    internal static IServiceCollection AddKeyRingRotation(this IServiceCollection services)
    {
        services.TryAddSingleton<KeyRingPartitionRotation>();
        services.TryAddSingleton<KeyRingPartitionsRotation>();
        return services;
    }
}
