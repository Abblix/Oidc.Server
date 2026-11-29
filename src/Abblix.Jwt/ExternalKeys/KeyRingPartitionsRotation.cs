// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

namespace Abblix.Jwt.ExternalKeys;

/// <summary>
/// Rotates the rings of partitions off the schedule, each with its view of one read of the store.
/// </summary>
/// <param name="rotation">Rotates the ring of one partition.</param>
/// <param name="setup">The store every partition shares.</param>
/// <param name="check">Judges where the host adopted its keys before any partition is rotated.</param>
internal sealed class KeyRingPartitionsRotation(
    KeyRingPartitionRotation rotation,
    KeyRingSetup setup,
    KeyRingStartupCheck check)
{
    /// <inheritdoc cref="IKeyRings.RotateAsync"/>
    public async Task<IReadOnlyDictionary<string, Exception>> RotateAsync(
        IReadOnlyCollection<string> partitions,
        CancellationToken cancellationToken)
    {
        // A rotation may take adopted keys, so where they are adopted is judged first, as a start or an opening is
        check.CheckAdoption();

        var round = new KeyRingStoreRound(setup.Store);
        return await PartitionFailures.CollectAsync(
            partitions,
            partition => rotation.RotateAsync(partition, round, cancellationToken),
            cancellationToken);
    }
}
