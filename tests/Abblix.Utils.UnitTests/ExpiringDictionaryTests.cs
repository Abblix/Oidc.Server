// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using Microsoft.Extensions.Time.Testing;

namespace Abblix.Utils.UnitTests;

public class ExpiringDictionaryTests
{
    private const string Key = "https://issuer.example.com/jwks";

    private static readonly TimeSpan Lifetime = TimeSpan.FromSeconds(30);

    [Fact]
    public void AValue_IsSeenUntilItsLifetimeEnds_AndNotAfter()
    {
        var time = new FakeTimeProvider();
        var dictionary = new ExpiringDictionary<string, string>(time);

        Assert.True(dictionary.TryAdd(Key, "key-set", Lifetime));
        time.Advance(Lifetime - TimeSpan.FromSeconds(1));
        Assert.True(dictionary.TryGetValue(Key, out var value));
        Assert.Equal("key-set", value);

        time.Advance(TimeSpan.FromSeconds(1));
        Assert.False(dictionary.TryGetValue(Key, out _));
    }

    [Fact]
    public void Adding_IsRefusedOverALiveEntry_AndReplacesAnExpiredOne()
    {
        var time = new FakeTimeProvider();
        var dictionary = new ExpiringDictionary<string, string>(time);
        dictionary.TryAdd(Key, "first", Lifetime);

        Assert.False(dictionary.TryAdd(Key, "second", Lifetime));
        time.Advance(Lifetime);
        Assert.True(dictionary.TryAdd(Key, "third", Lifetime));

        Assert.True(dictionary.TryGetValue(Key, out var value));
        Assert.Equal("third", value);
    }

    [Fact]
    public void Renewing_RestartsTheLifetime_OnlyOfTheValueNamed()
    {
        var time = new FakeTimeProvider();
        var dictionary = new ExpiringDictionary<string, string>(time);
        dictionary.TryAdd(Key, "key-set", Lifetime);

        time.Advance(Lifetime - TimeSpan.FromSeconds(1));
        Assert.False(dictionary.TryRenew(Key, "another", Lifetime));
        Assert.True(dictionary.TryRenew(Key, "key-set", Lifetime));

        time.Advance(Lifetime - TimeSpan.FromSeconds(1));
        Assert.True(dictionary.TryGetValue(Key, out _));
    }

    // A sliding expiry must never bring back what has lapsed, whether or not a sweep has removed it yet.
    [Fact]
    public void Renewing_AnExpiredEntry_DoesNotBringItBack()
    {
        var time = new FakeTimeProvider();
        var dictionary = new ExpiringDictionary<string, string>(time);
        dictionary.TryAdd(Key, "key-set", Lifetime);

        time.Advance(Lifetime);

        Assert.False(dictionary.TryRenew(Key, "key-set", Lifetime));
        Assert.False(dictionary.TryGetValue(Key, out _));
    }

    [Fact]
    public void Renewing_ComparesValuesByTheComparerGiven()
    {
        var time = new FakeTimeProvider();
        var ignoringCase = new ExpiringDictionary<string, string>(time, valueComparer: StringComparer.OrdinalIgnoreCase);
        var byDefault = new ExpiringDictionary<string, string>(time);
        ignoringCase.TryAdd(Key, "key-set", Lifetime);
        byDefault.TryAdd(Key, "key-set", Lifetime);

        Assert.True(ignoringCase.TryRenew(Key, "KEY-SET", Lifetime));
        Assert.False(byDefault.TryRenew(Key, "KEY-SET", Lifetime));
    }

    [Fact]
    public void AnInfiniteLifetime_NeverExpires()
    {
        var time = new FakeTimeProvider();
        var dictionary = new ExpiringDictionary<string, string>(time);
        dictionary.TryAdd(Key, "key-set", Timeout.InfiniteTimeSpan);

        time.Advance(TimeSpan.FromDays(3650));

        Assert.True(dictionary.TryGetValue(Key, out _));
    }

    [Fact]
    public void TheLongestLifetime_IsCounted()
    {
        var dictionary = new ExpiringDictionary<string, string>(TimeProvider.System);

        Assert.True(dictionary.TryAdd(Key, "key-set", TimeSpan.MaxValue));

        Assert.True(dictionary.TryGetValue(Key, out _));
    }

    [Fact]
    public void AZeroLifetime_HasExpiredAlready()
    {
        var dictionary = new ExpiringDictionary<string, string>(new FakeTimeProvider());

        Assert.True(dictionary.TryAdd(Key, "key-set", TimeSpan.Zero));

        Assert.False(dictionary.TryGetValue(Key, out _));
        Assert.True(dictionary.TryAdd(Key, "next", Lifetime));
    }

    [Fact]
    public void ExpiredEntries_AreSweptAsNewKeysArrive()
    {
        const int keysPerWave = 1000;
        var time = new FakeTimeProvider();
        var dictionary = new ExpiringDictionary<string, string>(time);

        for (var index = 0; index < keysPerWave; index++)
            dictionary.TryAdd($"first-{index}", "key-set", Lifetime);
        time.Advance(Lifetime);
        for (var index = 0; index < keysPerWave; index++)
            dictionary.TryAdd($"second-{index}", "key-set", Lifetime);

        Assert.InRange(dictionary.Count, keysPerWave, keysPerWave + keysPerWave / 2);
    }
}
