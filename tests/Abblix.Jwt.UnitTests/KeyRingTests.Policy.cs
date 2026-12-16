// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using Abblix.Jwt.ExternalKeys;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Abblix.Jwt.UnitTests;

public sealed partial class KeyRingTests
{
    // The longest span there is must not overflow the ring's period arithmetic.
    [Fact]
    public async Task ARingThatNeverForgets_KeepsTheRetiredKey_AcrossARotation()
    {
        var shared = new FakeStore();

        var (first, _) = CreateRing(shared, keepRetiredFor: TimeSpan.MaxValue);
        await first.RefreshAsync(TestContext.Current.CancellationToken);

        var (later, _) = CreateRing(shared, now: Now.AddDays(90), keepRetiredFor: TimeSpan.MaxValue);
        await later.RefreshAsync(TestContext.Current.CancellationToken);

        Assert.Equal(2, shared.Entries.Count);
    }

    // A period this long leaves the rotation grid no room before the current one.
    [Theory]
    [InlineData(long.MaxValue)]
    [InlineData(TimeSpan.TicksPerDay * 1500 * 366)]
    public async Task ARingThatBarelyRotates_AdoptsEveryExistingKey(long rotateEveryTicks)
    {
        var current = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256);
        var older = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256);

        var (ring, _) = CreateRing(rotateEvery: TimeSpan.FromTicks(rotateEveryTicks), adoptedKeys: [current, older]);
        await ring.RefreshAsync(TestContext.Current.CancellationToken);

        var served = ring.Get(PublicKeyUsages.Signature, includePrivateKeys: false).Select(key => key.KeyId).ToList();
        Assert.Equal(current.KeyId, served[0]);
        Assert.Contains(older.KeyId, served);
    }

    // A non-positive rotation period leaves no rotation grid; a negative retention drops a key still signing.
    [Theory]
    [InlineData(0, null)]
    [InlineData(-1, null)]
    [InlineData(30, -1)]
    public void APolicyTheRingCannotRotateOn_IsRefusedAtRegistration(int rotateEveryDays, int? keepRetiredForHours)
    {
        var policy = new MintedKeys
        {
            KeyEncryptionKeyName = KeyEncryptionKeyName,
            RotateEvery = TimeSpan.FromDays(rotateEveryDays),
            KeepRetiredFor = keepRetiredForHours is { } hours ? TimeSpan.FromHours(hours) : null,
        };

        Assert.Throws<ArgumentOutOfRangeException>(() => new ServiceCollection().AddKeyRing(policy));
    }
}
