// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0


namespace Abblix.Jwt.ExternalKeys;

/// <summary>
/// Configuration of the key ring.
/// </summary>
public sealed class KeyRingOptions
{
    /// <summary>
    /// How long a newly minted key is published before the ring starts producing with it.
    /// </summary>
    /// <remarks>
    /// A consumer caches the published key set, so a key that starts signing the moment it appears will sign
    /// tokens that consumers with a warm cache cannot yet verify. Publishing first and producing later closes
    /// that window: by the time a key leads its algorithm, every consumer refreshing on the usual schedule has
    /// already seen it.
    ///
    /// The value is therefore a property of how long consumers cache, not of how often keys rotate. An hour
    /// covers the caching most providers and clients default to. The OIDC server sets it from its own propagation
    /// window, the one its key set endpoint is cached for, over the value configured here.
    /// </remarks>
    public TimeSpan KeyRolloverPropagation { get; set; } = TimeSpan.FromHours(1);

    /// <summary>
    /// How often the ring is refreshed: half the propagation window, kept between a second and a day. A freshly
    /// minted key is announced for that window before it signs, so refreshing twice per window means no pod meets a
    /// token signed by a key it has not loaded.
    /// </summary>
    /// <remarks>
    /// Kept between a second and a day, so that every window a host may choose gives a period the refresh timer
    /// accepts: no window at all, for consumers that do not cache, still refreshes, and a window of months still
    /// picks up keys the other pods minted. A window under two seconds is shorter than two refreshes, so another
    /// pod may meet a token signed by a key it loads only at its next refresh.
    /// </remarks>
    internal TimeSpan RefreshPeriod => TimeSpan.FromTicks(
        Math.Clamp((KeyRolloverPropagation / 2).Ticks, ShortestRefreshPeriod.Ticks, LongestRefreshPeriod.Ticks));

    private static readonly TimeSpan ShortestRefreshPeriod = TimeSpan.FromSeconds(1);
    private static readonly TimeSpan LongestRefreshPeriod = TimeSpan.FromDays(1);

    /// <summary>
    /// The partition a ring serving one issuer keeps, whose entries are stored under their own ids.
    /// </summary>
    public const string DefaultPartition = "";

    /// <summary>
    /// The partitions the key ring keeps, each a ring of its own that mints, rotates and serves keys apart from the
    /// others, so no two partitions share a key. A server with one issuer keeps the default one. A server whose
    /// issuers come and go while it runs registers an <see cref="IKeyRingPartitions"/> instead, and the ring keeps
    /// the partitions it names rather than these, which are still checked at startup.
    /// </summary>
    /// <remarks>
    /// All partitions share the store: an entry of a partition other than the default is stored under its id with
    /// the partition name and a dot in front, which is why a name holds only letters, digits, '-', '_' and '~', and
    /// why the default partition keeps only entries whose id has no dot.
    /// </remarks>
    public IReadOnlyCollection<string> Partitions { get; set; } = [DefaultPartition];

    /// <summary>
    /// Whether <paramref name="partition"/> can name a partition: its name goes in front of its entries' ids in
    /// the store, so it holds only letters, digits, '-', '_' and '~', which every store accepts and none is a dot.
    /// </summary>
    /// <param name="partition">The name to judge.</param>
    public static bool IsPartitionName(string partition)
        => partition.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '~');

    /// <summary>
    /// <paramref name="partition"/>, when it can name a partition.
    /// </summary>
    /// <param name="partition">The name to judge.</param>
    /// <exception cref="ArgumentException"><paramref name="partition"/> cannot name a partition, so a ring over it
    /// would read and write the entries of another.</exception>
    internal static string PartitionNamed(string partition)
    {
        if (!IsPartitionName(partition))
        {
            throw new ArgumentException(
                $"'{partition}' cannot name a partition: its name goes in front of its entries' ids in the store, " +
                "so it holds only letters, digits, '-', '_' and '~'.",
                nameof(partition));
        }

        return partition;
    }
}
