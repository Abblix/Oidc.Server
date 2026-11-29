// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Globalization;

namespace Abblix.Jwt.ExternalKeys;

/// <summary>
/// The ids of the entries the ring mints, on the schedule and by a rotation.
/// </summary>
/// <remarks>
/// Written on the invariant culture, whose calendar is the Gregorian one: every pod computes the period id and finds
/// the key another pod minted for it only while all of them write the instant alike, whatever culture each host runs
/// under.
/// </remarks>
internal static class MintedEntries
{
    /// <summary>
    /// The id every pod computes identically for the period starting at <paramref name="periodStart"/>, which is what
    /// makes exactly one insert win.
    /// </summary>
    /// <remarks>
    /// It is built from the period on the rotation grid rather than from the clock, which is the whole point: two
    /// pods minting seconds apart still compute one id and race for it, instead of each creating a key. When a key
    /// was actually minted is recorded separately, since the period may have begun long before the pod got to it.
    /// </remarks>
    public static string PeriodId(string usage, string algorithm, DateTimeOffset periodStart)
        => string.Create(CultureInfo.InvariantCulture, $"{usage}-{algorithm}-{periodStart:yyyyMMddTHHmmssZ}");

    /// <summary>
    /// The id of a key a rotation mints at <paramref name="now"/>: one no other call computes, so every rotation adds
    /// its own key rather than racing another for one.
    /// </summary>
    /// <remarks>
    /// The random part is what keeps two calls apart, since two instances, or one stopped clock, can read one
    /// instant; the instant only tells an operator reading the store when the rotation was asked for. Ending in the
    /// random part rather than in the 'Z' every period id ends in, the id is never the id of a period, and it holds
    /// neither the dot a partition is separated by nor the prefix of an adopted entry.
    /// </remarks>
    public static string RotationId(string usage, string algorithm, DateTimeOffset now)
        => string.Create(
            CultureInfo.InvariantCulture,
            $"{usage}-{algorithm}-{now:yyyyMMddTHHmmssZ}-{Guid.NewGuid():N}");
}
