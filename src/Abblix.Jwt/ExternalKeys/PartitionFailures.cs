// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

namespace Abblix.Jwt.ExternalKeys;

/// <summary>
/// Takes one step over each of a set of partitions, each on its own, and collects why it failed for each partition it
/// failed for.
/// </summary>
internal static class PartitionFailures
{
    /// <summary>
    /// Takes <paramref name="step"/> over each of <paramref name="partitions"/>, so one failing leaves the others to
    /// go on, and answers why it failed by partition. A partition named twice is taken once.
    /// </summary>
    /// <param name="partitions">The partitions to take the step over.</param>
    /// <param name="step">The step over one partition.</param>
    /// <param name="cancellationToken">Stops the partitions not reached yet, each reported as canceled.</param>
    public static async Task<IReadOnlyDictionary<string, Exception>> CollectAsync(
        IReadOnlyCollection<string> partitions,
        Func<string, Task> step,
        CancellationToken cancellationToken)
    {
        var failures = new Dictionary<string, Exception>(StringComparer.Ordinal);
        // A partition named twice is taken once, so a rotation does not mint twice for it
        foreach (var partition in partitions.Distinct(StringComparer.Ordinal))
        {
            try
            {
                // Stopped, the partitions not reached yet are left as they were, and asking the store for them
                // would not end sooner
                cancellationToken.ThrowIfCancellationRequested();
                await step(partition);
            }
            catch (Exception exception)
            {
                failures[partition] = exception;
            }
        }

        return failures;
    }
}
