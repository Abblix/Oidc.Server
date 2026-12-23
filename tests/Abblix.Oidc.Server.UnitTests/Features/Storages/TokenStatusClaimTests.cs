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
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common.Implementation;
using Abblix.Oidc.Server.Features.Storages;
using Abblix.Oidc.Server.Features.Tokens.Revocation;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Options;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.Storages;

/// <summary>
/// Recording a token status only where none is recorded: of the callers racing for one token exactly one records it,
/// over the storage the library ships and over a host's own storage or registry that adds nothing for it.
/// </summary>
public class TokenStatusClaimTests
{
    private const string JwtId = "jti";

    private static readonly DateTimeOffset ExpiresAt = DateTimeOffset.UtcNow.AddHours(1);

    public static TheoryData<string, ITokenRegistry> Registries => new()
    {
        {
            "the shipped storage",
            new TokenRegistry(
                new DistributedCacheStorage(
                    new YieldingCache(), new JsonBinarySerializer()),
                new EntityStorageKeyFactory())
        },
        { "a host's storage", new TokenRegistry(new HostStorage(), new EntityStorageKeyFactory()) },
        { "a host's registry", new HostRegistry() },
    };

    [Theory]
    [MemberData(nameof(Registries))]
    public async Task ConcurrentClaims_RecordTheStatusOnce(string name, ITokenRegistry registry)
    {
        var claims = await Task.WhenAll(Enumerable.Range(0, 20).Select(
            _ => registry.TrySetStatusAsync(JwtId, JsonWebTokenStatus.Used, ExpiresAt)));

        Assert.True(claims.Count(claimed => claimed) == 1, name);
        Assert.Equal(JsonWebTokenStatus.Used, await registry.GetStatusAsync(JwtId));
        Assert.False(await registry.TrySetStatusAsync(JwtId, JsonWebTokenStatus.Revoked, ExpiresAt));
        Assert.Equal(JsonWebTokenStatus.Used, await registry.GetStatusAsync(JwtId));
    }

    /// <summary>
    /// A body that throws and a wait that is cancelled leave the key free for the next caller.
    /// </summary>
    [Fact]
    public async Task Gate_IsFreeAfterAFailedBodyAndACancelledWait()
    {
        const string key = "key";
        var gate = new StripedGate();
        await Assert.ThrowsAsync<TimeoutException>(
            () => gate.HoldAsync<bool>(key, () => throw new TimeoutException(), TestContext.Current.CancellationToken));

        var release = new TaskCompletionSource<bool>();
        var holding = gate.HoldAsync(key, () => release.Task, TestContext.Current.CancellationToken);
        using var cancellation = new CancellationTokenSource();
        var cancelled = gate.HoldAsync(key, () => Task.FromResult(true), cancellation.Token);
        await cancellation.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => cancelled.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken));

        var next = gate.HoldAsync(key, () => Task.FromResult(true), TestContext.Current.CancellationToken);
        Assert.False(next.IsCompleted);
        release.SetResult(true);
        Assert.True(await holding.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken));
        Assert.True(await next.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken));
    }

    /// <summary>
    /// A cache that gives up the thread between a read and the write after it, as one over a network does.
    /// </summary>
    private sealed class YieldingCache : IDistributedCache
    {
        private readonly MemoryDistributedCache _cache = new(Options.Create(new MemoryDistributedCacheOptions()));

        public async Task<byte[]?> GetAsync(string key, CancellationToken token = default)
        {
            var value = await _cache.GetAsync(key, token);
            await Task.Delay(1, token);
            return value;
        }

        public Task SetAsync(
            string key, byte[] value, DistributedCacheEntryOptions options, CancellationToken token = default)
            => _cache.SetAsync(key, value, options, token);

        public Task RemoveAsync(string key, CancellationToken token = default) => _cache.RemoveAsync(key, token);

        public Task RefreshAsync(string key, CancellationToken token = default) => _cache.RefreshAsync(key, token);

        public byte[]? Get(string key) => _cache.Get(key);

        public void Set(string key, byte[] value, DistributedCacheEntryOptions options)
            => _cache.Set(key, value, options);

        public void Remove(string key) => _cache.Remove(key);

        public void Refresh(string key) => _cache.Refresh(key);
    }

    private sealed class HostStorage : IEntityStorage
    {
        private readonly ConcurrentDictionary<string, object?> _values = new();

        public Task SetAsync<T>(string key, T value, StorageOptions options, CancellationToken? token = null)
        {
            _values[key] = value;
            return Task.CompletedTask;
        }

        public async Task<T?> GetAsync<T>(string key, bool removeOnRetrieval, CancellationToken? token = null)
        {
            var value = _values.GetValueOrDefault(key);
            await Task.Delay(1, token ?? CancellationToken.None);
            return value is T stored ? stored : default;
        }

        public Task RemoveAsync(string key, CancellationToken? token = null)
        {
            _values.TryRemove(key, out _);
            return Task.CompletedTask;
        }
    }

    private sealed class HostRegistry : ITokenRegistry
    {
        private readonly ConcurrentDictionary<string, JsonWebTokenStatus> _statuses = new();

        public async Task<JsonWebTokenStatus> GetStatusAsync(string jwtId)
        {
            var status = _statuses.GetValueOrDefault(jwtId);
            await Task.Delay(1);
            return status;
        }

        public Task SetStatusAsync(string jwtId, JsonWebTokenStatus status, DateTimeOffset expiresAt)
        {
            _statuses[jwtId] = status;
            return Task.CompletedTask;
        }
    }
}
