// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

namespace Abblix.Jwt.ExternalKeys;

/// <summary>
/// Writes the keys due on the rotation grid that the store does not hold yet, and the keys a rotation asks for.
/// </summary>
/// <param name="sealing">Seals a key before it is stored.</param>
/// <param name="policy">The roles a key is minted for.</param>
/// <param name="schedule">The rotation grid, and the clock a key's creation is read from.</param>
internal sealed class KeyRingMinting(KeyRingSealing sealing, MintedKeys policy, KeyRingSchedule schedule)
{
    /// <summary>
    /// Mints the keys the current period lacks, and reports whether it claimed any, whether this pod's claim won
    /// or another's did.
    /// </summary>
    public async Task<bool> MintDueKeysAsync(
        IReadOnlyList<StoredKey> entries,
        IKeyRingStore source,
        CancellationToken cancellationToken)
    {
        var claimed = false;

        foreach (var (usage, algorithm) in KeyRole.Of(policy))
        {
            var id = PeriodId(usage, algorithm);
            if (entries.Any(entry => entry.Id == id))
                continue;

            // False means another pod claimed this period first. Its key is as good as ours, and the ring must
            // hold exactly one, so the loser simply drops what it generated. Nothing is retried.
            _ = await MintAsync(id, usage, algorithm, source, cancellationToken);
            claimed = true;
        }

        return claimed;
    }

    /// <summary>
    /// Mints one key for each role now, off the grid, each under an id no other call computes.
    /// </summary>
    public async Task MintNowAsync(IKeyRingStore source, CancellationToken cancellationToken)
    {
        foreach (var (usage, algorithm) in KeyRole.Of(policy))
            _ = await MintAsync(RotationId(usage, algorithm), usage, algorithm, source, cancellationToken);
    }

    /// <summary>
    /// Generates a key for the role, seals it and offers it to the store under <paramref name="id"/>, reporting
    /// whether this caller took the id.
    /// </summary>
    private async Task<bool> MintAsync(
        string id,
        string usage,
        string algorithm,
        IKeyRingStore source,
        CancellationToken cancellationToken)
    {
        var jwe = await sealing.SealNewKeyAsync(usage, algorithm, cancellationToken);

        // Minted now, not at the start of the period. The period is a coordinate on the rotation grid and can
        // lie weeks in the past; dating the key by it would make it born already old, so the propagation
        // window would be long spent and it would start signing before any client could have fetched it.
        var entry = new StoredKey { Id = id, Jwe = jwe, CreatedAt = schedule.Now };
        return await source.TryAddAsync(entry, cancellationToken);
    }

    /// <summary>
    /// The id every pod computes identically for the current period, which is what makes exactly one insert win.
    /// </summary>
    /// <remarks>
    /// It is built from the period on the rotation grid rather than from the clock, which is the whole point: two
    /// pods minting seconds apart still compute one id and race for it, instead of each creating a key. When a key
    /// was actually minted is recorded separately, since the period may have begun long before the pod got to it.
    /// </remarks>
    private string PeriodId(string usage, string algorithm)
        => $"{usage}-{algorithm}-{schedule.CurrentPeriodStart:yyyyMMddTHHmmssZ}";

    /// <summary>
    /// The id of a key a rotation mints: one no other call computes, so every rotation adds its own key rather than
    /// racing another for one.
    /// </summary>
    /// <remarks>
    /// The random part is what keeps two calls apart, since two instances, or one stopped clock, can read one
    /// instant; the instant only tells an operator reading the store when the rotation was asked for. Ending in the
    /// random part rather than in the 'Z' every period id ends in, the id is never the id of a period, and it holds
    /// neither the dot a partition is separated by nor the prefix of an adopted entry.
    /// </remarks>
    private string RotationId(string usage, string algorithm)
        => $"{usage}-{algorithm}-{schedule.Now:yyyyMMddTHHmmssZ}-{Guid.NewGuid():N}";
}
