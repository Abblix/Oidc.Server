// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Collections.Concurrent;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Options;

namespace Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;

/// <summary>
/// An in-memory cache that keeps the name of every key a host reads, writes or removes.
/// </summary>
public sealed class KeyRecordingCache : IDistributedCache
{
    private readonly MemoryDistributedCache _inner = new(Options.Create(new MemoryDistributedCacheOptions()));
    private readonly ConcurrentQueue<string> _keys = [];

    /// <summary>The names used so far.</summary>
    public IReadOnlyCollection<string> Keys => _keys;

    /// <inheritdoc />
    public byte[]? Get(string key) => _inner.Get(Recorded(key));

    /// <inheritdoc />
    public Task<byte[]?> GetAsync(string key, CancellationToken token = default) => _inner.GetAsync(Recorded(key), token);

    /// <inheritdoc />
    public void Set(string key, byte[] value, DistributedCacheEntryOptions options)
        => _inner.Set(Recorded(key), value, options);

    /// <inheritdoc />
    public Task SetAsync(
        string key, byte[] value, DistributedCacheEntryOptions options, CancellationToken token = default)
        => _inner.SetAsync(Recorded(key), value, options, token);

    /// <inheritdoc />
    public void Refresh(string key) => _inner.Refresh(Recorded(key));

    /// <inheritdoc />
    public Task RefreshAsync(string key, CancellationToken token = default) => _inner.RefreshAsync(Recorded(key), token);

    /// <inheritdoc />
    public void Remove(string key) => _inner.Remove(Recorded(key));

    /// <inheritdoc />
    public Task RemoveAsync(string key, CancellationToken token = default) => _inner.RemoveAsync(Recorded(key), token);

    private string Recorded(string key)
    {
        _keys.Enqueue(key);
        return key;
    }
}
