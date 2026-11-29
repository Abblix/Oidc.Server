// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

namespace Abblix.Jwt.ExternalKeys;

/// <summary>
/// What every part of the key ring is set up with (Parameter Object): the policy the host registered the ring with,
/// the partitions it keeps and the store they share.
/// </summary>
/// <remarks>
/// The store is taken once, here, rather than by each part: a host's store registered for each resolution would
/// otherwise give each part a store of its own, and a deletion would report success over a store no key was ever
/// written to.
/// </remarks>
/// <param name="Policy">What every ring mints, and the key-encryption key sealing it.</param>
/// <param name="PartitionsKept">The partitions to keep.</param>
/// <param name="Store">The store every partition shares.</param>
internal sealed record KeyRingSetup(MintedKeys Policy, IKeyRingPartitions PartitionsKept, IKeyRingStore Store)
{
    /// <summary>
    /// <paramref name="partition"/>, unless the ring keeps a fixed set of partitions and it is not among them.
    /// </summary>
    /// <param name="partition">The partition to judge.</param>
    /// <exception cref="ArgumentException">The ring keeps a fixed set of partitions without
    /// <paramref name="partition"/>, so no issuer is served its keys.</exception>
    /// <remarks>
    /// Partitions that come and go cannot be judged so: a command run beside the service may not have read them.
    /// </remarks>
    public string Served(string partition)
    {
        if (PartitionsKept.Fixed is not { } fixedPartitions ||
            fixedPartitions.Contains(partition, StringComparer.Ordinal))
            return partition;

        throw new ArgumentException(
            $"The key ring never keeps the partition '{partition}', so no issuer is served its keys. Name the " +
            "partition of the issuer whose keys are meant.",
            nameof(partition));
    }
}
