// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using Microsoft.Extensions.Logging;

namespace Abblix.Jwt.ExternalKeys;

/// <summary>
/// Rotates the ring of one partition off the schedule.
/// </summary>
/// <param name="logger">Records each rotation, which an operator asks for and may have to account for.</param>
/// <param name="rings">The ring of each partition.</param>
/// <param name="setup">Judges whether an issuer may be served from a partition.</param>
internal sealed partial class KeyRingPartitionRotation(
    ILogger<KeyRingPartitionRotation> logger,
    KeyRingRegistry rings,
    KeyRingSetup setup)
{
    /// <summary>
    /// Rotates the ring of <paramref name="partition"/> from <paramref name="round"/>.
    /// </summary>
    /// <remarks>
    /// The ring this instance holds, so it serves the new keys at once; a ring it does not hold is built for this
    /// rotation alone and left to whoever keeps the partition. A partition <see cref="KeyRingSetup.MayServe"/> rules
    /// out is refused: a rotation answered as done there leaves every issuer signing with the key it was meant to
    /// replace.
    /// </remarks>
    public async Task RotateAsync(string partition, KeyRingStoreRound round, CancellationToken cancellationToken)
    {
        var ring = rings.Built(setup.Served(partition));
        await ring.RotateAsync(new PartitionedKeyRingStore(round, partition), cancellationToken);
        LogRotated(partition);
    }
}
