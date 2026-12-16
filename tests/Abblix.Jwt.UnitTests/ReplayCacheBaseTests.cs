// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using Abblix.Jwt.ReplayPrevention;
using Microsoft.Extensions.Time.Testing;
using Xunit;

namespace Abblix.Jwt.UnitTests;

// Indivisibility of the write is the backend's promise and is not asserted here: that would test its client.
public class ReplayCacheBaseTests
{
    private static readonly DateTimeOffset Now = DateTimeOffset.FromUnixTimeSeconds(1754040000);

    private sealed class RecordingCache(bool answer, TimeProvider clock, string prefix)
        : ReplayCacheBase(clock, prefix)
    {
        public string? Key { get; private set; }

        public TimeSpan TimeToLive { get; private set; }

        public int Calls { get; private set; }

        public CancellationToken Token { get; private set; }

        protected override Task<bool> ReserveIfAbsentAsync(
            string key, TimeSpan timeToLive, CancellationToken cancellationToken)
        {
            Key = key;
            TimeToLive = timeToLive;
            Token = cancellationToken;
            Calls++;
            return Task.FromResult(answer);
        }

        public string? RemovedKey { get; private set; }

        protected override Task RemoveAsync(string key, CancellationToken cancellationToken)
        {
            RemovedKey = key;
            Token = cancellationToken;
            return Task.CompletedTask;
        }
    }

    private static RecordingCache NewCache(bool answer = true, string prefix = "replay:")
        => new(answer, new FakeTimeProvider(Now), prefix);

    [Fact]
    public async Task TheBackendsAnswer_IsTheVerdict_InBothDirections()
    {
        var cancellationToken = TestContext.Current.CancellationToken;

        var accepted = NewCache(answer: true);
        Assert.True(await accepted.TryReserveAsync("jti-1", Now.AddMinutes(5), cancellationToken));

        // A backend that says the key was already there is reporting a replay, and the cache must
        // not soften that into anything else - it is the only observation of the fact there is.
        var refused = NewCache(answer: false);
        Assert.False(await refused.TryReserveAsync("jti-1", Now.AddMinutes(5), cancellationToken));

        Assert.Equal(1, accepted.Calls);
        Assert.Equal(1, refused.Calls);
    }

    [Fact]
    public async Task TheKey_CarriesThePrefix_SoTwoNamespacesCannotSeeEachOther()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var cache = NewCache(prefix: "rollout-after:");

        await cache.TryReserveAsync("jti-1", Now.AddMinutes(5), cancellationToken);

        Assert.Equal("rollout-after:jti-1", cache.Key);
    }

    [Fact]
    public async Task TheLifetime_IsTheFreshnessWindow_WhileItLasts()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var cache = NewCache();

        await cache.TryReserveAsync("jti-1", Now.AddMinutes(5), cancellationToken);

        Assert.Equal(TimeSpan.FromMinutes(5), cache.TimeToLive);

        // The backend is the only thing here that performs I/O, so a token that stopped at this
        // class would leave the one cancellable operation uncancellable.
        Assert.Equal(cancellationToken, cache.Token);
    }

    // A caller whose clock is behind asks for a negative lifetime, which backends reject by throwing; a caller
    // reading that failure as "not seen before" accepts every replay.
    [Fact]
    public async Task AnExpiryAlreadyElapsed_StillAsksForAPositiveLifetime()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var cache = NewCache();

        Assert.True(await cache.TryReserveAsync("jti-1", Now.AddSeconds(-30), cancellationToken));

        Assert.True(cache.TimeToLive > TimeSpan.Zero);
    }

    [Fact]
    public async Task AnEmptyIdentifier_IsRefused_RatherThanReservingThePrefixItself()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var cache = NewCache();

        await Assert.ThrowsAsync<ArgumentException>(
            () => cache.TryReserveAsync("", Now.AddMinutes(5), cancellationToken));

        // Nothing reached the backend: reserving the bare prefix would make the FIRST real token
        // under it read as a replay.
        Assert.Equal(0, cache.Calls);
    }

    [Fact]
    public async Task AReleaseRemovesTheKeyTheReservationWrote()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var cache = NewCache(prefix: "rollout-after:");

        using var release = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);

        await cache.TryReserveAsync("jti-1", Now.AddMinutes(5), cancellationToken);
        await cache.ReleaseAsync("jti-1", release.Token);

        Assert.Equal(cache.Key, cache.RemovedKey);
        Assert.Equal(release.Token, cache.Token);
    }

    [Fact]
    public async Task AnEmptyIdentifier_IsNotReleased()
    {
        var cache = NewCache();

        await Assert.ThrowsAsync<ArgumentException>(
            () => cache.ReleaseAsync("", TestContext.Current.CancellationToken));

        Assert.Null(cache.RemovedKey);
    }
}
