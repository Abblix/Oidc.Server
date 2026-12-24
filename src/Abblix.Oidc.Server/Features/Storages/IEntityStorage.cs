// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

namespace Abblix.Oidc.Server.Features.Storages;

/// <summary>
/// Key/value storage abstraction over short-lived OIDC entities (authorization codes, PAR
/// requests, CIBA/device authorization records, JWT statuses, rate-limit counters). Each entry
/// has an expiration policy expressed via <see cref="StorageOptions"/>; implementations may be
/// in-process or distributed.
/// </summary>
/// <remarks>
/// Implementations must support atomic get-and-remove semantics when
/// <c>removeOnRetrieval</c> is true so that single-use credentials (authorization codes, PAR
/// request URIs) cannot be replayed across concurrent token requests.
/// </remarks>
public interface IEntityStorage
{
    private static readonly StripedGate Gate = new();

    /// <summary>
    /// Stores an entity under <paramref name="key"/>, replacing any existing value, with the
    /// expiration behavior described by <paramref name="options"/>.
    /// </summary>
    /// <typeparam name="T">The type of the entity to store.</typeparam>
    /// <param name="key">The unique key used to store and later retrieve the value.</param>
    /// <param name="value">The entity to store.</param>
    /// <param name="options">Expiration policy for the stored entry.</param>
    /// <param name="token">An optional cancellation token.</param>
    /// <returns>A task that completes once the entity has been written.</returns>
    Task SetAsync<T>(string key, T value, StorageOptions options, CancellationToken? token = null);

    /// <summary>
    /// Retrieves the entity stored under <paramref name="key"/>, optionally deleting it
    /// atomically as part of the same operation to enforce single-use semantics.
    /// </summary>
    /// <typeparam name="T">The type of the entity to retrieve.</typeparam>
    /// <param name="key">The key associated with the entity.</param>
    /// <param name="removeOnRetrieval">When true, the entry must be removed atomically with the
    /// read so that a concurrent caller cannot observe the same value.</param>
    /// <param name="token">An optional cancellation token.</param>
    /// <returns>The stored entity, or <c>null</c> when no entry is present or it has expired.</returns>
    Task<T?> GetAsync<T>(string key, bool removeOnRetrieval, CancellationToken? token = null);

    /// <summary>
    /// Writes an entity only when <paramref name="key"/> carries none, and reports whether this caller
    /// is the one that wrote it.
    /// </summary>
    /// <remarks>
    /// Implementations must decide this between concurrent callers: of several racing for one key, at
    /// most one may be told it wrote. The default decides it between the callers of one process only; a storage
    /// serving several nodes overrides it with one command of its store, such as <c>SET key value NX</c> in Redis,
    /// and one wrapping another passes the call on. The default holds a gate while it calls
    /// <see cref="GetAsync{T}"/> and <see cref="SetAsync{T}"/>, so neither may call this member.
    /// </remarks>
    /// <typeparam name="T">The type of the entity to store.</typeparam>
    /// <param name="key">The key to claim.</param>
    /// <param name="value">The entity to store when the key is free.</param>
    /// <param name="options">Expiration policy for the entry, when one is written.</param>
    /// <param name="token">An optional cancellation token.</param>
    /// <returns>
    /// True when the key held nothing and this caller wrote the value; false when a value was already
    /// there.
    /// </returns>
    Task<bool> TrySetIfAbsentAsync<T>(string key, T value, StorageOptions options, CancellationToken? token = null)
        => Gate.HoldAsync(
            key,
            async () =>
            {
                if (!EqualityComparer<T?>.Default.Equals(await GetAsync<T>(key, false, token), default))
                    return false;

                await SetAsync(key, value, options, token);
                return true;
            },
            token ?? CancellationToken.None);

    /// <summary>
    /// Writes an entity only when <paramref name="key"/> still carries <paramref name="expected"/>, and reports
    /// whether this caller is the one that wrote it.
    /// </summary>
    /// <remarks>
    /// Implementations must decide this between concurrent callers: of several that read the same value and race
    /// to replace it, at most one may be told it wrote, and a key that holds nothing, or a value another caller has
    /// written since, is left as it is. This is what lets a record only ever move one way, such as a revocation
    /// cutoff that must never be moved back: the caller reads it, decides, and replaces it only if nobody changed it
    /// in between, or reads it again.
    /// <para>
    /// The other half is as binding: when nobody has written since the caller read, the caller must be told it
    /// wrote. The comparison is therefore of values, not of stored bytes - a value read and written again need not
    /// come back as the bytes another writer stored for it - and a replace that can never match leaves a caller
    /// that reads again and retries unable to record anything at all.
    /// </para>
    /// <para>
    /// The default decides it between the callers of one process only and compares by <see cref="object.Equals(object)"/>,
    /// so it fits a type comparing by value; a storage serving several nodes overrides it with one operation of its
    /// store, and one wrapping another passes the call on. It holds a gate while it calls <see cref="GetAsync{T}"/> and
    /// <see cref="SetAsync{T}"/>, so neither may call this member.
    /// </para>
    /// </remarks>
    /// <typeparam name="T">The type of the entity to store.</typeparam>
    /// <param name="key">The key whose value is replaced.</param>
    /// <param name="expected">The value the caller read and decided on.</param>
    /// <param name="value">The entity to store in its place.</param>
    /// <param name="options">Expiration policy for the entry, when one is written.</param>
    /// <param name="token">An optional cancellation token.</param>
    /// <returns>
    /// True when the key held <paramref name="expected"/> and this caller replaced it; false when it held nothing
    /// or another value.
    /// </returns>
    Task<bool> TryReplaceAsync<T>(
        string key, T expected, T value, StorageOptions options, CancellationToken? token = null)
        => Gate.HoldAsync(
            key,
            async () =>
            {
                if (!EqualityComparer<T?>.Default.Equals(await GetAsync<T>(key, false, token), expected))
                    return false;

                await SetAsync(key, value, options, token);
                return true;
            },
            token ?? CancellationToken.None);

    /// <summary>
    /// Removes the entity stored under <paramref name="key"/>; succeeds silently when no entry
    /// is present.
    /// </summary>
    /// <param name="key">The key of the entity to remove.</param>
    /// <param name="token">An optional cancellation token.</param>
    /// <returns>A task that completes once the removal request has been processed.</returns>
    Task RemoveAsync(string key, CancellationToken? token = null);
}
