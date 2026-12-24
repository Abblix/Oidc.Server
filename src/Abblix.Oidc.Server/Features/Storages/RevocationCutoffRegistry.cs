// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Features.Tokens.Revocation;

using Google.Protobuf.WellKnownTypes;

namespace Abblix.Oidc.Server.Features.Storages;

/// <summary>
/// Keeps revocation cutoffs in the same entity storage the rest of the server's short-lived state lives in.
/// </summary>
/// <param name="storage">Where the cutoff is written and read.</param>
/// <param name="keyFactory">Names the entry, so a deployment sharing one store across products keeps its
/// own namespace.</param>
public class RevocationCutoffRegistry(IEntityStorage storage, IEntityStorageKeyFactory keyFactory)
    : IRevocationCutoffRegistry
{
    // Static, so that every instance in the process decides over one gate
    private static readonly StripedGate Gate = new();

    /// <inheritdoc />
    public async Task<DateTimeOffset?> GetCutoffAsync(
        RevocationScope scope,
        string principal,
        CancellationToken cancellationToken = default)
    {
        var record = await storage.GetAsync<Proto.RevocationCutoff>(
            keyFactory.RevocationCutoffKey(scope, principal),
            false,
            cancellationToken);

        return record?.Cutoff?.ToDateTimeOffset();
    }

    /// <inheritdoc />
    /// <remarks>
    /// The record is read, merged and written under a gate shared by the callers of one process. Several nodes
    /// recording a cutoff for one principal at the same instant are ordered only by a registry that writes
    /// conditionally in its store.
    /// </remarks>
    public Task SetCutoffAsync(
        RevocationScope scope,
        string principal,
        DateTimeOffset cutoff,
        DateTimeOffset expiresAt,
        CancellationToken cancellationToken = default)
    {
        var key = keyFactory.RevocationCutoffKey(scope, principal);

        return Gate.HoldAsync(
            key,
            async () =>
            {
                var stored = await storage.GetAsync<Proto.RevocationCutoff>(key, false, cancellationToken);
                if (Merged(stored, cutoff, expiresAt) is not { } merged)
                    return false;

                await storage.SetAsync(
                    key,
                    merged,
                    new StorageOptions { AbsoluteExpiration = merged.ExpiresAt.ToDateTimeOffset() },
                    cancellationToken);
                return true;
            },
            cancellationToken);
    }

    /// <summary>
    /// The record to write over <paramref name="stored"/>, keeping the later cutoff and the later expiry, or null
    /// when it already holds both.
    /// </summary>
    private static Proto.RevocationCutoff? Merged(
        Proto.RevocationCutoff? stored, DateTimeOffset cutoff, DateTimeOffset expiresAt)
    {
        var keptCutoff = Later(stored?.Cutoff, cutoff);
        var cutoffKept = keptCutoff == stored?.Cutoff?.ToDateTimeOffset();

        // When a record with no stored expiry lapses is unknown. Counted from its own cutoff, the span this call asks
        // for ends no earlier than that, unless the retention was lowered since.
        var keptExpiry = stored is { ExpiresAt: null } && cutoffKept
            ? keptCutoff + (expiresAt - cutoff)
            : Later(stored?.ExpiresAt, expiresAt);
        if (cutoffKept && keptExpiry == stored?.ExpiresAt?.ToDateTimeOffset())
            return null;

        return new Proto.RevocationCutoff
        {
            Cutoff = Timestamp.FromDateTimeOffset(keptCutoff),
            ExpiresAt = Timestamp.FromDateTimeOffset(keptExpiry),
        };
    }

    /// <summary>
    /// The later of a recorded instant and a new one; an instant not recorded yields the new one.
    /// </summary>
    private static DateTimeOffset Later(Timestamp? recorded, DateTimeOffset given)
        => recorded?.ToDateTimeOffset() is { } instant && instant > given ? instant : given;
}
