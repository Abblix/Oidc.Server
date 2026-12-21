// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Features.Storages;

namespace Abblix.Oidc.Server.UnitTests.Features.ReplayPrevention;

// Like a shared store whose add-if-absent is its one atomic operation: reads and plain writes throw, so a replay
// cache that read first or wrote unconditionally fails instead of passing by luck
internal sealed class AddIfAbsentOnlyStorage : IEntityStorage
{
    private readonly ConcurrentDictionary<string, object?> _entries = new();
    private readonly ConcurrentQueue<string> _claimed = new();
    private readonly ConcurrentQueue<StorageOptions> _lifetimes = new();

    public IReadOnlyCollection<string> Claimed => _claimed.ToArray();

    public IReadOnlyCollection<StorageOptions> Lifetimes => _lifetimes.ToArray();

    public IReadOnlyCollection<string> Held => [.. _entries.Keys];

    public Task<bool> TrySetIfAbsentAsync<T>(
        string key, T value, StorageOptions options, CancellationToken? token = null)
    {
        _claimed.Enqueue(key);
        _lifetimes.Enqueue(options);
        return Task.FromResult(_entries.TryAdd(key, value));
    }

    public Task RemoveAsync(string key, CancellationToken? token = null)
    {
        _entries.TryRemove(key, out _);
        return Task.CompletedTask;
    }

    public Task SetAsync<T>(string key, T value, StorageOptions options, CancellationToken? token = null)
        => throw new NotSupportedException(nameof(SetAsync));

    public Task<T?> GetAsync<T>(string key, bool removeOnRetrieval, CancellationToken? token = null)
        => throw new NotSupportedException(nameof(GetAsync));

    public Task<bool> TryReplaceAsync<T>(
        string key, T expected, T value, StorageOptions options, CancellationToken? token = null)
        => throw new NotSupportedException(nameof(TryReplaceAsync));

    public Task<bool> TryExtendAsync(string key, StorageOptions options, CancellationToken? token = null)
        => throw new NotSupportedException(nameof(TryExtendAsync));
}
