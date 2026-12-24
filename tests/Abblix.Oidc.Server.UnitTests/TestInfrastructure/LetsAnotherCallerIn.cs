// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Caching.Distributed;

namespace Abblix.Oidc.Server.UnitTests.TestInfrastructure;

/// <summary>
/// A cache that, once, runs another caller's whole cycle between one caller's read of a key and what that caller does
/// with the value.
/// </summary>
/// <param name="inner">The cache every call is forwarded to.</param>
/// <param name="watched">The key whose read lets the other caller in.</param>
public sealed class LetsAnotherCallerIn(IDistributedCache inner, string watched) : IDistributedCache
{
    private Func<Task>? _other;
    private int _readsLeft;

    /// <summary>
    /// Lets <paramref name="other"/> in at the <paramref name="read"/>-th read of the watched key from now.
    /// </summary>
    public void OnRead(int read, Func<Task> other) => (_readsLeft, _other) = (read, other);

    /// <inheritdoc />
    public async Task<byte[]?> GetAsync(string key, CancellationToken token = default)
    {
        var value = await inner.GetAsync(key, token);
        if (key == watched && --_readsLeft == 0)
            await _other!();

        return value;
    }

    /// <inheritdoc />
    public byte[]? Get(string key) => inner.Get(key);

    /// <inheritdoc />
    public void Set(string key, byte[] value, DistributedCacheEntryOptions options) => inner.Set(key, value, options);

    /// <inheritdoc />
    public Task SetAsync(
        string key, byte[] value, DistributedCacheEntryOptions options, CancellationToken token = default)
        => inner.SetAsync(key, value, options, token);

    /// <inheritdoc />
    public void Refresh(string key) => inner.Refresh(key);

    /// <inheritdoc />
    public Task RefreshAsync(string key, CancellationToken token = default) => inner.RefreshAsync(key, token);

    /// <inheritdoc />
    public void Remove(string key) => inner.Remove(key);

    /// <inheritdoc />
    public Task RemoveAsync(string key, CancellationToken token = default) => inner.RemoveAsync(key, token);
}
