// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using Abblix.Jwt.ExternalKeys;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Abblix.Jwt.UnitTests;

// Composed as the container composes them, for a test that hands the ring its own store and partitions.
internal sealed class KeyRingParts
{
    public KeyRingParts(IServiceProvider provider, MintedKeys policy, IKeyRingStore store, IKeyRingPartitions kept)
    {
        var setup = new KeyRingSetup(policy, kept, store);
        Check = new KeyRingStartupCheck(setup, provider.GetRequiredService<IKeyCustodian>());
        Registry = new KeyRingRegistry(new KeyRingFactory(provider, policy, store, Check), setup);
        var opening = new KeyRingPartitionOpening(
            Registry,
            provider.GetRequiredService<IOptions<KeyRingOptions>>(),
            provider.GetRequiredService<TimeProvider>());
        Rings = new KeyRings(
            Registry,
            new KeyRingPartitionsOpening(opening, setup, Check),
            new KeyRingEntriesRemoval(setup),
            new KeyRingPartitionsRotation(
                new KeyRingPartitionRotation(
                    provider.GetRequiredService<ILogger<KeyRingPartitionRotation>>(), Registry, setup),
                setup,
                Check));
        Rounds = new KeyRingRounds(Registry, setup, provider.GetRequiredService<IOptions<KeyRingOptions>>());
    }

    public KeyRingRegistry Registry { get; }
    public KeyRings Rings { get; }
    public KeyRingStartupCheck Check { get; }
    public KeyRingRounds Rounds { get; }

    public IKeyRing For(string partition) => Rings.For(partition);

    public KeyRing Ring(string partition) => Registry.Ring(partition);

    public void Close(string partition) => Rings.Close(partition);

    public Task<IReadOnlyDictionary<string, Exception>> OpenAsync(
        IReadOnlyCollection<string> partitions,
        CancellationToken cancellationToken)
        => Rings.OpenAsync(partitions, cancellationToken);

    public Task<IReadOnlyDictionary<string, Exception>> DeleteAsync(
        IReadOnlyCollection<string> partitions,
        CancellationToken cancellationToken)
        => Rings.DeleteAsync(partitions, cancellationToken);

    public void CheckAdoption() => Check.CheckAdoption();

    public Task CheckKeyEncryptionKeyAsync(CancellationToken cancellationToken)
        => Check.CheckKeyEncryptionKeyAsync(cancellationToken);

    public IReadOnlyList<KeyRingPartitionRefresh> BeginRound(bool exceptOpened = false)
        => Rounds.BeginRound(exceptOpened);
}
