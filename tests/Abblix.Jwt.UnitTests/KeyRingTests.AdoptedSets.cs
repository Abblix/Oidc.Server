// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using Abblix.Jwt.ExternalKeys;
using Xunit;

namespace Abblix.Jwt.UnitTests;

public sealed partial class KeyRingTests
{
    private static JsonWebKey AdoptableSigningKey(string keyId)
        => JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256) with { KeyId = keyId };

    private static IEnumerable<string?> Published(KeyRing ring, string usage)
        => ring.Get(usage, includePrivateKeys: false).Select(key => key.KeyId);

    // Adopted keys do not succeed one another: each stays published until a minted key has served the retention.
    [Fact]
    public async Task SeveralAdoptedKeysOfOneRole_StayPublished_UntilTheMintedKeyHasServedTheRetention()
    {
        var store = new FakeStore();
        var propagation = TimeSpan.FromHours(1);
        var adopted = new[] { AdoptableSigningKey("first"), AdoptableSigningKey("second"), AdoptableSigningKey("third") };
        var (adopting, _) = CreateRing(store, propagation: propagation, adoptedKeys: adopted);
        await adopting.RefreshAsync(TestContext.Current.CancellationToken);

        // The minted key has taken over; every adopted key is still within the retention window
        var (afterTakeover, _) = CreateRing(store, propagation: propagation, now: Now + AnnouncementOf(propagation) + TimeSpan.FromMinutes(1));
        await afterTakeover.RefreshAsync(TestContext.Current.CancellationToken);
        Assert.Equal(["first", "second", "third"], Published(afterTakeover, PublicKeyUsages.Signature).Skip(1).Order());

        // The minted key has signed for one rotation period, the default retention, past its announcement
        var (afterRetention, _) = CreateRing(
            store, propagation: propagation, now: Now + AnnouncementOf(propagation) + TimeSpan.FromDays(30) + TimeSpan.FromMinutes(1));
        await afterRetention.RefreshAsync(TestContext.Current.CancellationToken);
        Assert.DoesNotContain(Published(afterRetention, PublicKeyUsages.Signature), id => id is "first" or "second" or "third");
    }

    // Retention counts from the minted key that replaces an adopted one, not from the other adopted keys.
    [Fact]
    public async Task AShortRetention_KeepsEveryAdoptedKey_ThroughTheAdoptingRefresh()
    {
        var (ring, _) = CreateRing(
            keepRetiredFor: TimeSpan.FromHours(1),
            adoptedKeys: [AdoptableSigningKey("first"), AdoptableSigningKey("second")]);

        await ring.RefreshAsync(TestContext.Current.CancellationToken);

        var published = Published(ring, PublicKeyUsages.Signature).ToList();
        Assert.Equal("first", published[0]);
        Assert.Contains("second", published);
    }

    // No minted key ever takes over a role nobody mints for, so none of its adopted keys is replaced.
    [Fact]
    public async Task AdoptedKeysOfARoleNobodyMintsFor_NeverRetire()
    {
        var store = new FakeStore();
        var encryptionKeys = new[]
        {
            JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Encryption, EncryptionAlgorithms.KeyManagement.RsaOaep256)
                with { KeyId = "enc-first" },
            JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Encryption, EncryptionAlgorithms.KeyManagement.RsaOaep256)
                with { KeyId = "enc-second" },
        };
        var (adopting, _) = CreateRing(store, adoptedKeys: encryptionKeys);
        await adopting.RefreshAsync(TestContext.Current.CancellationToken);

        var (later, _) = CreateRing(store, now: Now + TimeSpan.FromDays(90));
        await later.RefreshAsync(TestContext.Current.CancellationToken);

        Assert.Equal(["enc-first", "enc-second"], Published(later, PublicKeyUsages.Encryption).Order());
    }

    [Fact]
    public async Task TheFirstListedAdoptedKeySigns_WhateverOrderTheStoreListsIn()
    {
        var store = new FakeStore { ListsInReverse = true };
        var (ring, _) = CreateRing(store, adoptedKeys: [AdoptableSigningKey("first"), AdoptableSigningKey("second")]);

        await ring.RefreshAsync(TestContext.Current.CancellationToken);

        Assert.Equal("first", Published(ring, PublicKeyUsages.Signature).First());
    }

    // The ticks put the clock off the millisecond, so a store rounding creation times could reorder the keys.
    [Fact]
    public async Task TheFirstListedAdoptedKeySigns_InAStoreKeepingMilliseconds()
    {
        var store = new FakeStore { KeepsMilliseconds = true, ListsInReverse = true };
        var (ring, _) = CreateRing(
            store, now: Now.AddTicks(12_345), adoptedKeys: [AdoptableSigningKey("first"), AdoptableSigningKey("second")]);

        await ring.RefreshAsync(TestContext.Current.CancellationToken);

        Assert.Equal("first", Published(ring, PublicKeyUsages.Signature).First());
    }

    // Pods adopting within one rotation period date the set alike, so a set written by two keeps one order.
    [Fact]
    public async Task PodsAdoptingInOnePeriod_DateTheSetAlike()
    {
        var adopted = new[] { AdoptableSigningKey("first"), AdoptableSigningKey("second") };
        var (oneStore, ofOne) = (new FakeStore(), new FakeStore());
        var (one, _) = CreateRing(oneStore, adoptedKeys: adopted);
        var (other, _) = CreateRing(ofOne, now: Now + TimeSpan.FromSeconds(5), adoptedKeys: adopted);

        await one.RefreshAsync(TestContext.Current.CancellationToken);
        await other.RefreshAsync(TestContext.Current.CancellationToken);

        Assert.Equal(
            oneStore.Entries.Where(entry => entry.Id.StartsWith("adopted-")).Select(entry => (entry.Id, entry.CreatedAt)),
            ofOne.Entries.Where(entry => entry.Id.StartsWith("adopted-")).Select(entry => (entry.Id, entry.CreatedAt)));
    }

    // A key without use serves both roles, so beside an adopted encryption key the encryption role holds two.
    [Fact]
    public async Task AKeyWithoutUseBesideAnEncryptionKey_StaysUntilTheMintedEncryptionKeyHasServedTheRetention()
    {
        var store = new FakeStore();
        var propagation = TimeSpan.FromHours(1);
        var adopted = new[] { UnrestrictedKey("both"), AdoptableEncryptionKey("enc") };
        var (adopting, _) = CreateRing(
            store, propagation: propagation, encryptionAlgorithm: EncryptionAlgorithms.KeyManagement.RsaOaep256,
            adoptedKeys: adopted);
        await adopting.RefreshAsync(TestContext.Current.CancellationToken);

        var (afterTakeover, _) = CreateRing(
            store, propagation: propagation, now: Now + AnnouncementOf(propagation) + TimeSpan.FromMinutes(1),
            encryptionAlgorithm: EncryptionAlgorithms.KeyManagement.RsaOaep256);
        await afterTakeover.RefreshAsync(TestContext.Current.CancellationToken);
        Assert.Contains("both", Published(afterTakeover, PublicKeyUsages.Encryption));
        Assert.Contains("enc", Published(afterTakeover, PublicKeyUsages.Encryption));

        var (afterRetention, _) = CreateRing(
            store, propagation: propagation, now: Now + AnnouncementOf(propagation) + TimeSpan.FromDays(30) + TimeSpan.FromMinutes(1),
            encryptionAlgorithm: EncryptionAlgorithms.KeyManagement.RsaOaep256);
        await afterRetention.RefreshAsync(TestContext.Current.CancellationToken);
        Assert.DoesNotContain(Published(afterRetention, PublicKeyUsages.Encryption), id => id is "both" or "enc");
    }

    [Fact]
    public async Task AKeyWithoutUseBesideAnEncryptionKey_NeverRetires_WhenNothingIsMintedForEncryption()
    {
        var store = new FakeStore();
        var (adopting, _) = CreateRing(store, adoptedKeys: [UnrestrictedKey("both"), AdoptableEncryptionKey("enc")]);
        await adopting.RefreshAsync(TestContext.Current.CancellationToken);

        var (later, _) = CreateRing(store, now: Now + TimeSpan.FromDays(90));
        await later.RefreshAsync(TestContext.Current.CancellationToken);

        Assert.Equal(["both", "enc"], Published(later, PublicKeyUsages.Encryption).Order());
    }

    private static JsonWebKey UnrestrictedKey(string keyId)
        => JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256)
            with { KeyId = keyId, Usage = null };

    private static JsonWebKey AdoptableEncryptionKey(string keyId)
        => JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Encryption, EncryptionAlgorithms.KeyManagement.RsaOaep256)
            with { KeyId = keyId };

    // A key written by a later refresh is not dated newer, so the first listed key still signs.
    [Fact]
    public async Task AnAdoptedSetCompletedLater_StillSignsWithTheFirstListedKey()
    {
        var store = new FakeStore { WritesBeforeFailure = 1 };
        var adopted = new[] { AdoptableSigningKey("first"), AdoptableSigningKey("second") };
        var (failing, _) = CreateRing(store, adoptedKeys: adopted);
        await Assert.ThrowsAsync<InvalidOperationException>(
            () => failing.RefreshAsync(TestContext.Current.CancellationToken));

        var (completing, _) = CreateRing(store, now: Now + TimeSpan.FromMinutes(10), adoptedKeys: adopted);
        await completing.RefreshAsync(TestContext.Current.CancellationToken);

        Assert.Equal("first", Published(completing, PublicKeyUsages.Signature).First());
    }
}
