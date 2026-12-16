// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0


using Abblix.Jwt.ExternalKeys;
using Microsoft.Extensions.DependencyInjection;
using Moq;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Xunit;

namespace Abblix.Jwt.UnitTests;

public class InMemoryKeyRingTests
{
    private static readonly LocalKeys Policy = new()
    {
        RotateEvery = TimeSpan.FromDays(30),
        KeepRetiredFor = TimeSpan.FromDays(7),

        // Strength does not matter here; a size below the floor would be refused when the key is created.
        RsaKeySize = KeySizeFloors.MinimumRsaKeyBits,
    };

    private static InMemoryKeyRing CreateRing(TimeProvider timeProvider, LocalKeys? policy = null)
        => new(
            policy ?? Policy,
            Options.Create(new KeyRingOptions { KeyRolloverPropagation = TimeSpan.Zero }),
            timeProvider);

    // Before any refresh an empty set would read as a provider that signs with nothing.
    [Fact]
    public void MintsOnFirstUse()
    {
        var ring = CreateRing(new FakeTimeProvider());

        var keys = ring.Get(PublicKeyUsages.Signature, includePrivateKeys: true);

        Assert.Single(keys);
    }

    // The newest key's age is what tells a stopped rotation from a working one.
    [Fact]
    public async Task ReportsWhenItsNewestKeyAppeared()
    {
        var time = new FakeTimeProvider();
        var ring = CreateRing(time);
        ring.Get(PublicKeyUsages.Signature, includePrivateKeys: false);

        var minted = time.GetUtcNow();
        time.Advance(Policy.RotateEvery);
        await ring.RefreshAsync(TestContext.Current.CancellationToken);

        // The rotation that just happened, not the one before it: an age read off the oldest key would keep
        // growing while rotation worked, and would say nothing when it stopped.
        Assert.Equal(minted + Policy.RotateEvery, ring.NewestKeyCreatedAt(PublicKeyUsages.Signature));
    }

    [Fact]
    public void ReportsNothing_ForARoleItHoldsNoKeyFor()
    {
        var ring = CreateRing(new FakeTimeProvider());
        ring.Get(PublicKeyUsages.Signature, includePrivateKeys: false);

        // The policy names no encryption algorithm, so the ring mints nothing for that role.
        Assert.Null(ring.NewestKeyCreatedAt(PublicKeyUsages.Encryption));
    }

    // A health check that minted would report health it created itself, so asking must not mint.
    // Read off the keys held afterwards: a body that mints but reports the old age answers the same.
    [Fact]
    public void ReportingItsFreshness_MintsNothing()
    {
        var time = new FakeTimeProvider();
        var ring = CreateRing(time);

        Assert.Null(ring.NewestKeyCreatedAt(PublicKeyUsages.Signature));

        time.Advance(TimeSpan.FromDays(1));
        ring.Get(PublicKeyUsages.Signature, includePrivateKeys: false);

        Assert.Equal(time.GetUtcNow(), ring.NewestKeyCreatedAt(PublicKeyUsages.Signature));
    }

    [Fact]
    public void MintsOnlyTheRolesThePolicyNames()
    {
        var ring = CreateRing(new FakeTimeProvider());

        Assert.Empty(ring.Get(PublicKeyUsages.Encryption, includePrivateKeys: false));
        Assert.Single(ring.Get(PublicKeyUsages.Signature, includePrivateKeys: false));
    }

    [Fact]
    public void MintsAnEncryptionKeyWhenAsked()
    {
        var ring = CreateRing(
            new FakeTimeProvider(),
            Policy with { EncryptionAlgorithm = EncryptionAlgorithms.KeyManagement.RsaOaep });

        Assert.Single(ring.Get(PublicKeyUsages.Encryption, includePrivateKeys: false));
    }

    [Fact]
    public void AKeyMintedWhileTheFirstIsAnnounced_DoesNotSignAheadOfAKeySetConsumersHold()
    {
        var time = new FakeTimeProvider();
        var policy = Policy with { RotateEvery = TimeSpan.FromMinutes(40) };
        var ring = new InMemoryKeyRing(
            policy,
            Options.Create(new KeyRingOptions { KeyRolloverPropagation = TimeSpan.FromHours(1) }),
            time);

        var held = Assert.Single(ring.Get(PublicKeyUsages.Signature, includePrivateKeys: false));
        time.Advance(policy.RotateEvery);

        var keys = ring.Get(PublicKeyUsages.Signature, includePrivateKeys: false).ToArray();
        Assert.Equal(2, keys.Length);
        Assert.Equal(held.ComputeJwkThumbprintBase64Url(), keys[0].ComputeJwkThumbprintBase64Url());
    }

    [Fact]
    public void DoesNotMintOnEveryCall()
    {
        var ring = CreateRing(new FakeTimeProvider());

        var first = ring.Get(PublicKeyUsages.Signature, includePrivateKeys: false).Single();
        var second = ring.Get(PublicKeyUsages.Signature, includePrivateKeys: false).Single();

        Assert.Equal(first.KeyId, second.KeyId);
    }

    // The retired key stays offered: dropping it at once would fail everything it signed.
    [Fact]
    public void RotatesWithoutDroppingTheRetiredKey()
    {
        var timeProvider = new FakeTimeProvider();
        var ring = CreateRing(timeProvider);

        var original = ring.Get(PublicKeyUsages.Signature, includePrivateKeys: false).Single();
        timeProvider.Advance(TimeSpan.FromDays(31));

        var keys = ring.Get(PublicKeyUsages.Signature, includePrivateKeys: false).ToList();

        Assert.Equal(2, keys.Count);
        Assert.NotEqual(original.KeyId, keys[0].KeyId);
        Assert.Contains(keys, key => key.KeyId == original.KeyId);
    }

    [Fact]
    public void DropsAKeyOnceNothingItProducedCanRemain()
    {
        var timeProvider = new FakeTimeProvider();
        var ring = CreateRing(timeProvider);

        var original = ring.Get(PublicKeyUsages.Signature, includePrivateKeys: false).Single();

        // Past the rotation period and past the retention window that follows it.
        timeProvider.Advance(TimeSpan.FromDays(38));

        var keys = ring.Get(PublicKeyUsages.Signature, includePrivateKeys: false).ToList();

        Assert.DoesNotContain(keys, key => key.KeyId == original.KeyId);
        Assert.NotEmpty(keys);
    }

    // Serving a key past its date is better than leaving a role with nothing to sign with.
    [Fact]
    public void NeverLeavesARoleWithNoKey()
    {
        var timeProvider = new FakeTimeProvider();
        var ring = CreateRing(timeProvider);

        ring.Get(PublicKeyUsages.Signature, includePrivateKeys: false);
        timeProvider.Advance(TimeSpan.FromDays(3650));

        Assert.NotEmpty(ring.Get(PublicKeyUsages.Signature, includePrivateKeys: false));
    }

    [Fact]
    public void HandsOverThePrivateHalfOnlyWhenAsked()
    {
        var ring = CreateRing(new FakeTimeProvider());

        Assert.True(ring.Get(PublicKeyUsages.Signature, includePrivateKeys: true).Single().HasPrivateKey);
        Assert.False(ring.Get(PublicKeyUsages.Signature, includePrivateKeys: false).Single().HasPrivateKey);
    }

    // A host that registered a store expects its keys shared between processes; this ring shares nothing.
    [Fact]
    public void RefusesToIgnoreAStoreTheHostRegistered()
    {
        var services = new ServiceCollection();
        services.AddSingleton(Mock.Of<IKeyRingStore>());

        var exception = Assert.Throws<InvalidOperationException>(() => services.AddInMemoryKeyRing(Policy));

        Assert.Contains(nameof(IKeyRingStore), exception.Message);
    }

    [Fact]
    public void RegistersWithoutAStore()
    {
        var services = new ServiceCollection();
        services.AddSingleton(TimeProvider.System);
        services.AddOptions<KeyRingOptions>();

        services.AddInMemoryKeyRing(Policy);

        using var serviceProvider = services.BuildServiceProvider();
        Assert.IsType<InMemoryKeyRing>(serviceProvider.GetRequiredService<IKeyRing>());
    }

    // A request that read the clock before another rotated must not choose its key as of that earlier moment.
    [Fact]
    public void RequestsDuringARotation_AllProduceWithTheNewKey()
    {
        var ct = TestContext.Current.CancellationToken;
        var moment = new AsyncLocal<DateTimeOffset?>();
        var holdNextRead = new AsyncLocal<bool>();
        using var held = new ManualResetEventSlim();
        using var release = new ManualResetEventSlim();
        var clock = new Mock<TimeProvider>();
        clock.Setup(time => time.GetUtcNow()).Returns(() =>
        {
            if (holdNextRead.Value)
            {
                holdNextRead.Value = false;
                held.Set();
                release.Wait(TimeSpan.FromSeconds(5), ct);
            }

            return moment.Value ?? DateTimeOffset.UnixEpoch;
        });

        var ring = CreateRing(clock.Object, Policy with { EncryptionAlgorithm = null });
        var retired = ring.Get(PublicKeyUsages.Signature, includePrivateKeys: false).Single().KeyId;

        var due = DateTimeOffset.UnixEpoch + Policy.RotateEvery + TimeSpan.FromDays(1);
        string? first = null;
        Exception? failure = null;
        var firstThread = new Thread(() =>
        {
            moment.Value = due;
            holdNextRead.Value = true;
            try
            {
                first = ring.Get(PublicKeyUsages.Signature, includePrivateKeys: false).First().KeyId;
            }
            catch (Exception exception)
            {
                failure = exception;
            }
        }) { IsBackground = true };
        firstThread.Start();
        Assert.True(held.Wait(TimeSpan.FromSeconds(5), ct));

        string? second = null;
        var secondThread = new Thread(() =>
        {
            moment.Value = due + TimeSpan.FromSeconds(1);
            try
            {
                second = ring.Get(PublicKeyUsages.Signature, includePrivateKeys: false).First().KeyId;
            }
            catch (Exception exception)
            {
                failure = exception;
            }
        }) { IsBackground = true };
        secondThread.Start();

        // The second request gets as far as it can while the first is held in its clock read: waiting, or done
        Assert.True(SpinWait.SpinUntil(
            () => secondThread.ThreadState.HasFlag(ThreadState.WaitSleepJoin) ||
                  secondThread.ThreadState.HasFlag(ThreadState.Stopped),
            TimeSpan.FromSeconds(5)));
        release.Set();
        Assert.True(firstThread.Join(TimeSpan.FromSeconds(5)));
        Assert.True(secondThread.Join(TimeSpan.FromSeconds(5)));

        Assert.Null(failure);
        Assert.NotEqual(retired, first);
        Assert.Equal(first, second);
    }

    // The longest span there is must not overflow the arithmetic on the ring's periods.
    [Fact]
    public async Task APolicyThatNeverRotates_KeepsItsKeyAcrossYears()
    {
        var time = new FakeTimeProvider();
        var ring = CreateRing(time, Policy with { RotateEvery = TimeSpan.MaxValue });
        var key = ring.Get(PublicKeyUsages.Signature, includePrivateKeys: false).Single().KeyId;

        time.Advance(TimeSpan.FromDays(3650));
        await ring.RefreshAsync(TestContext.Current.CancellationToken);

        Assert.Equal(key, ring.Get(PublicKeyUsages.Signature, includePrivateKeys: false).Single().KeyId);
    }

    [Fact]
    public async Task APolicyThatNeverForgets_KeepsTheRetiredKeys()
    {
        var time = new FakeTimeProvider();
        var ring = CreateRing(time, Policy with { KeepRetiredFor = TimeSpan.MaxValue });
        var first = ring.Get(PublicKeyUsages.Signature, includePrivateKeys: false).Single().KeyId;

        time.Advance(Policy.RotateEvery * 2.5);
        await ring.RefreshAsync(TestContext.Current.CancellationToken);
        time.Advance(Policy.RotateEvery * 2.5);
        await ring.RefreshAsync(TestContext.Current.CancellationToken);

        var keys = ring.Get(PublicKeyUsages.Signature, includePrivateKeys: false).Select(key => key.KeyId).ToList();
        Assert.Equal(3, keys.Count);
        Assert.Contains(first, keys);
    }

    // A host's clock can be corrected backwards.
    [Fact]
    public void APolicyThatNeverRotates_KeepsItsKey_WhenTheClockMovesBack()
    {
        var now = DateTimeOffset.UnixEpoch + TimeSpan.FromDays(1);
        var clock = new Mock<TimeProvider>();
        clock.Setup(time => time.GetUtcNow()).Returns(() => now);
        var ring = CreateRing(clock.Object, Policy with { RotateEvery = TimeSpan.MaxValue });
        var key = ring.Get(PublicKeyUsages.Signature, includePrivateKeys: false).Single().KeyId;

        now = DateTimeOffset.UnixEpoch;

        Assert.Equal(key, ring.Get(PublicKeyUsages.Signature, includePrivateKeys: false).Single().KeyId);
    }

    // A non-positive rotation period mints on every request; a negative retention drops a signing key.
    [Theory]
    [InlineData(0, 7)]
    [InlineData(-1, 7)]
    [InlineData(30, -1)]
    public void APolicyTheRingCannotRotateOn_IsRefusedAtRegistration(int rotateEveryDays, int keepRetiredForDays)
    {
        var policy = Policy with
        {
            RotateEvery = TimeSpan.FromDays(rotateEveryDays),
            KeepRetiredFor = TimeSpan.FromDays(keepRetiredForDays),
        };

        Assert.Throws<ArgumentOutOfRangeException>(() => new ServiceCollection().AddInMemoryKeyRing(policy));
    }

    // Caught at startup, or every key request would fail once the ring is first made.
    [Fact]
    public async Task ARetentionShorterThanTheAnnouncementOfANewKey_StopsTheHostAtStartup()
    {
        var services = new ServiceCollection();
        services.Configure<KeyRingOptions>(options => options.KeyRolloverPropagation = TimeSpan.FromDays(30));
        services.AddInMemoryKeyRing(Policy);
        await using var provider = services.BuildServiceProvider();

        await Assert.ThrowsAsync<OptionsValidationException>(() => provider
            .GetRequiredService<IAsyncStartupValidator>()
            .ValidateAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task ASecondRegistration_DoesNotStopTheHost_OverAPolicyNoRingRuns()
    {
        var services = new ServiceCollection();
        services.Configure<KeyRingOptions>(options => options.KeyRolloverPropagation = TimeSpan.FromHours(2));
        services.AddInMemoryKeyRing(Policy);
        services.AddInMemoryKeyRing(Policy with { KeepRetiredFor = TimeSpan.FromHours(1) });
        await using var provider = services.BuildServiceProvider();

        await provider
            .GetRequiredService<IAsyncStartupValidator>()
            .ValidateAsync(TestContext.Current.CancellationToken);
    }

    // Token validation reads the clock, and a host using this package alone registers none elsewhere.
    [Fact]
    public async Task ARingOfTheHostsOwn_StillLeavesTheClockRegistered()
    {
        var services = new ServiceCollection();
        services.AddSingleton(Mock.Of<IKeyRing>());
        services.AddInMemoryKeyRing(Policy);
        await using var provider = services.BuildServiceProvider();

        Assert.NotNull(provider.GetService<TimeProvider>());
    }

    // A retention shorter than the announcement drops the signing key before its successor may sign.
    [Fact]
    public void ARetentionShorterThanTheAnnouncementOfANewKey_IsRefused()
    {
        var options = Options.Create(new KeyRingOptions { KeyRolloverPropagation = TimeSpan.FromHours(2) });
        var policy = Policy with { KeepRetiredFor = TimeSpan.FromHours(1) };

        Assert.Throws<ArgumentOutOfRangeException>(() => new InMemoryKeyRing(policy, options, new FakeTimeProvider()));
    }
}
