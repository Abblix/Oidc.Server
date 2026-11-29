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
/// <param name="rings">The ring of each partition.</param>
/// <param name="setup">The store every partition shares.</param>
/// <param name="check">Judges where the host adopted its keys before any partition is rotated.</param>
internal sealed class KeyRingPartitionsRotation(
    KeyRingRegistry rings,
    KeyRingSetup setup,
    KeyRingStartupCheck check)
{
    /// <inheritdoc cref="IKeyRings.RotateAsync"/>
    public async Task<IReadOnlyDictionary<string, Exception>> RotateAsync(
        IReadOnlyCollection<string> partitions,
        CancellationToken cancellationToken)
    {
        // A rotation mints, which ends adoption, so it is judged first, as a start or an opening is
        check.CheckAdoption();

        // The ring this instance holds, so it serves the new keys at once; a ring it does not hold is built for this
        // rotation alone and left to whoever keeps the partition. A partition KeyRingSetup.MayServe rules out is
        // refused: a rotation answered as done there leaves every issuer signing with the key it was meant to replace.
        var round = new KeyRingStoreRound(setup.Store);
        return await PartitionFailures.CollectAsync(
            partitions,
            partition => rings.Built(setup.Served(partition)).RotateAsync(
                new PartitionedKeyRingStore(round, partition),
                cancellationToken),
            cancellationToken);
    }
}
