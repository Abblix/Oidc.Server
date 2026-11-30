// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Globalization;
using Abblix.Jwt.ExternalKeys;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Xunit;

namespace Abblix.Jwt.UnitTests;

public sealed partial class KeyRingTests
{
    private static readonly TimeSpan RotationPropagation = TimeSpan.FromHours(1);
    private static readonly TimeSpan RotationAnnouncement = AnnouncementOf(RotationPropagation);
    private static readonly TimeSpan RotationKeepRetiredFor = TimeSpan.FromHours(2);

    /// <summary>
    /// One instance of a deployment: the rings of the unnamed partition over <paramref name="store"/>, which every
    /// instance shares, read at <paramref name="time"/>.
    /// </summary>
    private KeyRingParts Instance(
        FakeStore store,
        TimeProvider time,
        IReadOnlyList<JsonWebKey>? adoptedKeys = null,
        JsonWebKey? keyEncryptionKey = null)
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddJsonWebTokens();
        services.AddSingleton(StubCustodian(keyEncryptionKey ?? _keyEncryptionKey));
        services.ComposeExternalKeyBackends();
        services.AddSingleton<KeyEnvelope>();
        services.AddSingleton(time);
        var options = Options.Create(new KeyRingOptions { KeyRolloverPropagation = RotationPropagation });
        services.AddSingleton(options);
        var provider = services.BuildServiceProvider();
        _providers.Add(provider);

        return new KeyRingParts(
            provider,
            new MintedKeys
            {
                KeyEncryptionKeyName = KeyEncryptionKeyName,
                RotateEvery = TimeSpan.FromDays(30),
                KeepRetiredFor = RotationKeepRetiredFor,
                EncryptionAlgorithm = EncryptionAlgorithms.KeyManagement.RsaOaep256,
                AdoptedKeys = Adopted(KeyRingOptions.DefaultPartition, adoptedKeys),
            },
            store,
            new OptionsKeyRingPartitions(options));
    }

    private static Task<IReadOnlyDictionary<string, Exception>> Rotate(KeyRingParts rings, params string[] partitions)
        => rings.Rings.RotateAsync(
            partitions.Length == 0 ? [KeyRingOptions.DefaultPartition] : partitions,
            TestContext.Current.CancellationToken);

    private static string[] IdsOf(FakeStore store, string usage)
        => store.Entries
            .Where(entry => entry.Id.StartsWith(usage + "-", StringComparison.Ordinal))
            .Select(entry => entry.Id)
            .ToArray();

    private static JsonWebKey Signing(KeyRingParts rings)
        => rings.For(KeyRingOptions.DefaultPartition).Get(PublicKeyUsages.Signature, includePrivateKeys: false).First();

    /// <summary>
    /// A rotation adds one entry for each role the ring mints, under an id no period of the grid is named by.
    /// </summary>
    [Fact]
    public async Task ARotation_AddsOneEntryPerRole_UnderAnIdNoPeriodIsNamedBy()
    {
        var store = new FakeStore();
        var time = new FakeTimeProvider(Now);
        var rings = Instance(store, time);
        await rings.Ring(KeyRingOptions.DefaultPartition).RefreshAsync(TestContext.Current.CancellationToken);
        var scheduled = store.Entries.Select(entry => entry.Id).ToArray();

        time.Advance(TimeSpan.FromMinutes(1));
        Assert.Empty(await Rotate(rings));

        var added = store.Entries.Where(entry => !scheduled.Contains(entry.Id)).ToArray();
        Assert.Equal(2, added.Length);
        Assert.Single(added, entry => entry.Id.StartsWith(
            $"{PublicKeyUsages.Signature}-{SigningAlgorithms.RS256}-", StringComparison.Ordinal));
        Assert.Single(added, entry => entry.Id.StartsWith(
            $"{PublicKeyUsages.Encryption}-{EncryptionAlgorithms.KeyManagement.RsaOaep256}-", StringComparison.Ordinal));

        // Sealed like every minted entry, dated when it was minted, and named with nothing a partition or adoption reads
        Assert.All(added, entry =>
        {
            Assert.Equal(5, entry.Jwe.Split('.').Length);
            Assert.Equal(time.GetUtcNow(), entry.CreatedAt);
            Assert.DoesNotContain('.', entry.Id);
            Assert.False(AdoptedEntries.IsAdopted(entry.Id));
        });
    }

    /// <summary>
    /// The rotated key is published at once and signs only after its announcement, on the instance that
    /// rotated and on every other one sharing the store from its next refresh.
    /// </summary>
    [Fact]
    public async Task ARotatedKey_IsPublishedAtOnce_AndSignsOnlyAfterItsAnnouncement()
    {
        var ct = TestContext.Current.CancellationToken;
        var store = new FakeStore();
        var time = new FakeTimeProvider(Now);
        var rotating = Instance(store, time);
        var other = Instance(store, time);
        await rotating.Ring(KeyRingOptions.DefaultPartition).RefreshAsync(ct);
        await other.Ring(KeyRingOptions.DefaultPartition).RefreshAsync(ct);

        // Past the first key's own announcement, so it is the one signing when the rotation comes
        time.Advance(RotationAnnouncement + TimeSpan.FromMinutes(1));
        var before = Signing(rotating);

        Assert.Empty(await Rotate(rotating));

        var published = rotating.For(KeyRingOptions.DefaultPartition)
            .Get(PublicKeyUsages.Signature, includePrivateKeys: false).ToArray();
        Assert.Equal(2, published.Length);
        Assert.Equal(before.KeyId, published[0].KeyId);

        // Another instance takes the key on its next refresh, with no restart
        await other.Ring(KeyRingOptions.DefaultPartition).RefreshAsync(ct);
        Assert.Equal(
            published.Select(key => key.KeyId).Order(StringComparer.Ordinal),
            other.For(KeyRingOptions.DefaultPartition).Get(PublicKeyUsages.Signature, includePrivateKeys: false)
                .Select(key => key.KeyId).Order(StringComparer.Ordinal));
        Assert.Equal(before.KeyId, Signing(other).KeyId);

        time.Advance(RotationAnnouncement - TimeSpan.FromSeconds(1));
        Assert.Equal(before.KeyId, Signing(other).KeyId);

        time.Advance(TimeSpan.FromSeconds(1));
        await other.Ring(KeyRingOptions.DefaultPartition).RefreshAsync(ct);
        Assert.Equal(published[1].KeyId, Signing(other).KeyId);
    }

    /// <summary>
    /// A key set another instance published just before it loaded the rotated key, held for the whole propagation
    /// window, still names the key every instance signs with.
    /// </summary>
    /// <param name="refreshPeriods">How long the other instance goes without loading the ring: a period between two
    /// rounds, one and a half for a partition opened before it is kept, two when a round fails.</param>
    [Theory]
    [InlineData(1)]
    [InlineData(1.5)]
    [InlineData(2)]
    public async Task AKeySetHeldForThePropagationWindow_NamesTheKeyThatSigns(double refreshPeriods)
    {
        var ct = TestContext.Current.CancellationToken;
        var store = new FakeStore();
        var time = new FakeTimeProvider(Now);
        var rotating = Instance(store, time);
        var other = Instance(store, time);
        await rotating.Ring(KeyRingOptions.DefaultPartition).RefreshAsync(ct);

        // Far past the first key's own announcement, so it is the one signing when the rotation comes
        time.Advance(TimeSpan.FromDays(1));
        await other.Ring(KeyRingOptions.DefaultPartition).RefreshAsync(ct);
        Assert.Empty(await Rotate(rotating));

        var untilLoaded = new KeyRingOptions { KeyRolloverPropagation = RotationPropagation }.RefreshPeriod * refreshPeriods;
        time.Advance(untilLoaded - TimeSpan.FromSeconds(1));
        var held = other.For(KeyRingOptions.DefaultPartition)
            .Get(PublicKeyUsages.Signature, includePrivateKeys: false)
            .Select(key => key.ComputeJwkThumbprintBase64Url())
            .ToArray();
        time.Advance(TimeSpan.FromSeconds(1));
        await other.Ring(KeyRingOptions.DefaultPartition).RefreshAsync(ct);

        // The last second the held set is fresh
        time.Advance(RotationPropagation - TimeSpan.FromSeconds(2));
        Assert.Contains(Signing(rotating).ComputeJwkThumbprintBase64Url(), held);
        Assert.Contains(Signing(other).ComputeJwkThumbprintBase64Url(), held);
    }

    /// <summary>
    /// A key minted while the first one is still being announced does not sign ahead of it: the first key signs
    /// until the new one has been announced for its whole period.
    /// </summary>
    /// <param name="firstKeyAgeMinutes">How old the first key is when the second is minted.</param>
    [Theory]
    [InlineData(30)]
    [InlineData(90)]
    public async Task AKeyMintedWhileTheFirstIsAnnounced_SignsOnlyAfterItsOwnAnnouncement(int firstKeyAgeMinutes)
    {
        var ct = TestContext.Current.CancellationToken;
        var store = new FakeStore();
        var time = new FakeTimeProvider(Now);
        var rings = Instance(store, time);
        await rings.Ring(KeyRingOptions.DefaultPartition).RefreshAsync(ct);
        var first = Signing(rings).ComputeJwkThumbprintBase64Url();

        time.Advance(TimeSpan.FromMinutes(firstKeyAgeMinutes));
        Assert.Empty(await Rotate(rings));
        Assert.Equal(first, Signing(rings).ComputeJwkThumbprintBase64Url());

        time.Advance(RotationAnnouncement - TimeSpan.FromSeconds(1));
        Assert.Equal(first, Signing(rings).ComputeJwkThumbprintBase64Url());

        time.Advance(TimeSpan.FromSeconds(1));
        Assert.NotEqual(first, Signing(rings).ComputeJwkThumbprintBase64Url());
    }

    /// <summary>
    /// The ids are written on the Gregorian calendar whatever the culture a host runs under, so a pod in a culture
    /// counting years otherwise finds the period key the others minted rather than minting a second one.
    /// </summary>
    [Fact]
    public async Task EntryIds_AreTheSame_UnderACultureCountingYearsOtherwise()
    {
        var store = new FakeStore();
        var time = new FakeTimeProvider(Now);
        var culture = CultureInfo.CurrentCulture;
        try
        {
            CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo("th-TH");
            var rings = Instance(store, time);
            await rings.Ring(KeyRingOptions.DefaultPartition).RefreshAsync(TestContext.Current.CancellationToken);
            Assert.Empty(await Rotate(rings));
        }
        finally
        {
            CultureInfo.CurrentCulture = culture;
        }

        var signing = IdsOf(store, PublicKeyUsages.Signature);
        Assert.Contains($"{PublicKeyUsages.Signature}-{SigningAlgorithms.RS256}-20260704T000000Z", signing);
        Assert.Single(signing, id => id.StartsWith(
            $"{PublicKeyUsages.Signature}-{SigningAlgorithms.RS256}-20260717T120000Z-", StringComparison.Ordinal));
    }

    /// <summary>
    /// A second rotation within one period mints another key, named apart from the first.
    /// </summary>
    [Fact]
    public async Task ASecondRotationInOnePeriod_MintsAnotherKey()
    {
        var store = new FakeStore();
        var rings = Instance(store, new FakeTimeProvider(Now));
        await rings.Ring(KeyRingOptions.DefaultPartition).RefreshAsync(TestContext.Current.CancellationToken);

        Assert.Empty(await Rotate(rings));
        Assert.Empty(await Rotate(rings));

        // The period's own key, and one for each rotation, though the clock never moved
        var signing = IdsOf(store, PublicKeyUsages.Signature);
        Assert.Equal(3, signing.Length);
        Assert.Equal(3, signing.Distinct(StringComparer.Ordinal).Count());
    }

    /// <summary>
    /// Two instances rotating at one instant each add one key for each role per call, neither losing its key to
    /// the other nor adding more.
    /// </summary>
    [Fact]
    public async Task TwoInstancesRotatingAtOneInstant_AddOneKeyPerRoleEach()
    {
        var store = new FakeStore();
        var time = new FakeTimeProvider(Now);
        var first = Instance(store, time);
        var second = Instance(store, time);
        await first.Ring(KeyRingOptions.DefaultPartition).RefreshAsync(TestContext.Current.CancellationToken);

        var failures = await Task.WhenAll(Rotate(first), Rotate(second));

        Assert.All(failures, Assert.Empty);
        Assert.Equal(3, IdsOf(store, PublicKeyUsages.Signature).Length);
        Assert.Equal(3, IdsOf(store, PublicKeyUsages.Encryption).Length);
    }

    /// <summary>
    /// A rotation leaves the schedule as it was: an instance starting after it mints nothing, and the next period
    /// of the grid still mints its key.
    /// </summary>
    [Fact]
    public async Task ARotation_LeavesTheScheduleAsItWas()
    {
        var ct = TestContext.Current.CancellationToken;
        var store = new FakeStore();
        var time = new FakeTimeProvider(Now);
        await Instance(store, time).Ring(KeyRingOptions.DefaultPartition).RefreshAsync(ct);
        time.Advance(TimeSpan.FromMinutes(1));
        Assert.Empty(await Rotate(Instance(store, time)));
        var afterRotation = store.Entries.Select(entry => entry.Id).Order(StringComparer.Ordinal).ToArray();

        await Instance(store, time).Ring(KeyRingOptions.DefaultPartition).RefreshAsync(ct);
        Assert.Equal(afterRotation, store.Entries.Select(entry => entry.Id).Order(StringComparer.Ordinal));

        // The test clock's period began 2026-07-04T00:00Z on a thirty-day grid, so the next one 2026-08-03T00:00Z
        time.SetUtcNow(new DateTimeOffset(2026, 8, 3, 0, 0, 0, TimeSpan.Zero));
        await Instance(store, time).Ring(KeyRingOptions.DefaultPartition).RefreshAsync(ct);
        Assert.Contains(
            $"{PublicKeyUsages.Signature}-{SigningAlgorithms.RS256}-20260803T000000Z",
            IdsOf(store, PublicKeyUsages.Signature));
    }

    /// <summary>
    /// The key a rotation replaces retires as any key does, once its successor, the rotated key, has signed for
    /// as long as a retired key is kept.
    /// </summary>
    [Fact]
    public async Task TheKeyARotationReplaces_RetiresMeasuredFromTheRotatedKey()
    {
        var ct = TestContext.Current.CancellationToken;
        var store = new FakeStore();
        var time = new FakeTimeProvider(Now);
        await Instance(store, time).Ring(KeyRingOptions.DefaultPartition).RefreshAsync(ct);
        var replaced = Assert.Single(IdsOf(store, PublicKeyUsages.Signature));

        time.Advance(TimeSpan.FromMinutes(1));
        Assert.Empty(await Rotate(Instance(store, time)));
        var rotated = Assert.Single(IdsOf(store, PublicKeyUsages.Signature), id => id != replaced);

        time.Advance(RotationAnnouncement + RotationKeepRetiredFor);
        await Instance(store, time).Ring(KeyRingOptions.DefaultPartition).RefreshAsync(ct);
        Assert.Contains(replaced, IdsOf(store, PublicKeyUsages.Signature));

        time.Advance(TimeSpan.FromSeconds(1));
        await Instance(store, time).Ring(KeyRingOptions.DefaultPartition).RefreshAsync(ct);
        Assert.Equal([rotated], IdsOf(store, PublicKeyUsages.Signature));
    }

    /// <summary>
    /// A partition holding no key is refused with nothing written: the store read is not the service's, or no issuer
    /// was ever served from the partition, and keys minted there would be read by nobody.
    /// </summary>
    [Fact]
    public async Task RotatingAPartitionHoldingNoKey_IsRefused_WithNothingWritten()
    {
        var store = new FakeStore();

        var failure = Assert.Single(await Rotate(Instance(store, new FakeTimeProvider(Now))));

        Assert.IsType<InvalidOperationException>(failure.Value);
        Assert.Empty(store.Entries);
    }

    /// <summary>
    /// A rotation run with another key-encryption key than the one sealing what the partition holds is refused before
    /// it writes anything, since every refresh of the partition would fail on the keys it stored.
    /// </summary>
    [Fact]
    public async Task ARotationWhoseKeyEncryptionKeyOpensNothingStored_IsRefused_WithTheStoreUnchanged()
    {
        var store = new FakeStore();
        var time = new FakeTimeProvider(Now);
        await Instance(store, time).Ring(KeyRingOptions.DefaultPartition).RefreshAsync(
            TestContext.Current.CancellationToken);
        var before = store.Entries.ToArray();
        var another = JsonWebKeyFactory
            .CreateRsa(PublicKeyUsages.Encryption, EncryptionAlgorithms.KeyManagement.RsaOaep256)
            with { KeyId = $"{KeyEncryptionKeyName}:2" };

        var failure = Assert.Single(await Rotate(Instance(store, time, keyEncryptionKey: another)));

        Assert.IsType<InvalidOperationException>(failure.Value);
        Assert.Equal(before, store.Entries);
    }

    /// <summary>
    /// A rotation with another key-encryption key than the one sealing what the partition holds writes nothing even
    /// where adoption has keys still to take: the proof that the partition opens comes before every write.
    /// </summary>
    [Fact]
    public async Task ARotationWhoseKeyEncryptionKeyOpensNothingStored_TakesNoPendingAdoptedKey()
    {
        var first = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256)
            with { KeyId = "first" };
        var second = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256)
            with { KeyId = "second" };
        var store = new FakeStore { WritesBeforeFailure = 1 };
        var time = new FakeTimeProvider(Now);
        await Assert.ThrowsAsync<InvalidOperationException>(() => Instance(store, time, [first, second])
            .Ring(KeyRingOptions.DefaultPartition).RefreshAsync(TestContext.Current.CancellationToken));
        var before = store.Entries.ToArray();
        var another = JsonWebKeyFactory
            .CreateRsa(PublicKeyUsages.Encryption, EncryptionAlgorithms.KeyManagement.RsaOaep256)
            with { KeyId = $"{KeyEncryptionKeyName}:2" };

        var failure = Assert.Single(await Rotate(Instance(store, time, [first, second], another)));

        Assert.IsType<InvalidOperationException>(failure.Value);
        Assert.Equal(before, store.Entries);
    }

    /// <summary>
    /// An adopted set whose writing stopped partway is completed by a rotation before its key, which would otherwise
    /// end adoption with the rest of the set never taken.
    /// </summary>
    [Fact]
    public async Task ARotation_CompletesAnAdoptedSetWrittenPartway_BeforeItsKey()
    {
        var first = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256)
            with { KeyId = "first" };
        var second = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256)
            with { KeyId = "second" };
        var store = new FakeStore { WritesBeforeFailure = 1 };
        var rings = Instance(store, new FakeTimeProvider(Now), [first, second]);
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            rings.Ring(KeyRingOptions.DefaultPartition).RefreshAsync(TestContext.Current.CancellationToken));
        Assert.Single(store.Entries);

        Assert.Empty(await Rotate(rings));

        Assert.Equal(2, store.Entries.Count(entry => AdoptedEntries.IsAdopted(entry.Id)));
    }

    /// <summary>
    /// A rotation decides nothing the service's own refresh decides: it mints no period key, though the clock is in a
    /// period the store has none for, and removes no key, though one is past its retention.
    /// </summary>
    [Fact]
    public async Task ARotation_MintsNoPeriodKey_AndRetiresNothing()
    {
        var ct = TestContext.Current.CancellationToken;
        var store = new FakeStore();
        var time = new FakeTimeProvider(Now);
        await Instance(store, time).Ring(KeyRingOptions.DefaultPartition).RefreshAsync(ct);
        var retiring = Assert.Single(IdsOf(store, PublicKeyUsages.Signature));

        // The next period's key, then past its own window and the retention of the key it replaced
        time.SetUtcNow(new DateTimeOffset(2026, 8, 3, 0, 0, 0, TimeSpan.Zero));
        await Instance(store, time).Ring(KeyRingOptions.DefaultPartition).RefreshAsync(ct);
        time.SetUtcNow(new DateTimeOffset(2026, 9, 2, 0, 0, 0, TimeSpan.Zero) + RotationAnnouncement);
        var before = IdsOf(store, PublicKeyUsages.Signature);

        Assert.Empty(await Rotate(Instance(store, time)));

        var after = IdsOf(store, PublicKeyUsages.Signature);
        Assert.Contains(retiring, after);
        Assert.DoesNotContain($"{PublicKeyUsages.Signature}-{SigningAlgorithms.RS256}-20260902T000000Z", after);
        Assert.Equal(before.Length + 1, after.Length);
    }

    /// <summary>
    /// A partition named twice in one call is rotated once.
    /// </summary>
    [Fact]
    public async Task APartitionNamedTwice_IsRotatedOnce()
    {
        var store = new FakeStore();
        var rings = Instance(store, new FakeTimeProvider(Now));
        await rings.Ring(KeyRingOptions.DefaultPartition).RefreshAsync(TestContext.Current.CancellationToken);

        Assert.Empty(await Rotate(rings, KeyRingOptions.DefaultPartition, KeyRingOptions.DefaultPartition));

        Assert.Equal(2, IdsOf(store, PublicKeyUsages.Signature).Length);
    }

    /// <summary>
    /// A store failing after the signing key was written reports the partition, while the key it wrote stays stored,
    /// as the answer says it may.
    /// </summary>
    [Fact]
    public async Task AFailureAfterTheSigningKeyIsWritten_ReportsThePartition_AndTheKeyStaysStored()
    {
        var store = new FakeStore();
        var rings = Instance(store, new FakeTimeProvider(Now));
        await rings.Ring(KeyRingOptions.DefaultPartition).RefreshAsync(TestContext.Current.CancellationToken);
        store.WritesBeforeFailure = 1;

        Assert.Single(await Rotate(rings));

        Assert.Equal(2, IdsOf(store, PublicKeyUsages.Signature).Length);
        Assert.Single(IdsOf(store, PublicKeyUsages.Encryption));
    }

    /// <summary>
    /// A rotation is refused for a name that cannot name a partition, which would otherwise write into another
    /// partition's entries, and nothing is written.
    /// </summary>
    [Theory]
    [InlineData("tenants/acme")]
    [InlineData("acme.eu")]
    public async Task RotatingAPartitionNamedWithCharactersAStoreMayRefuse_IsRefused(string partition)
    {
        var store = new FakeStore();

        var failure = Assert.Single(await Rotate(Instance(store, new FakeTimeProvider(Now)), partition));

        Assert.Equal(partition, failure.Key);
        Assert.IsType<ArgumentException>(failure.Value);
        Assert.Empty(store.Entries);
    }

    /// <summary>
    /// Keys adopted where no partition takes them refuse a rotation before anything is minted, as they refuse the
    /// start: the rotated key would end adoption in the partitions rotated.
    /// </summary>
    [Fact]
    public async Task KeysAdoptedIntoAPartitionNeverKept_RefuseTheRotation_WithNothingMinted()
    {
        var adopted = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature);
        var (rings, _, store) = CreateRings(
            TimeSpan.FromHours(1), new FakeTimeProvider(Now), Adopted("initech", [adopted]), "acme");

        await Assert.ThrowsAsync<InvalidOperationException>(() => Rotate(rings, "acme"));

        Assert.Empty(store.Entries);
    }

    /// <summary>
    /// A partition a ring of fixed partitions never keeps is refused, the unnamed one of a server whose issuers have
    /// partitions of their own included, and nothing is written: a rotation reported done there would leave every
    /// issuer signing with the key it was meant to replace.
    /// </summary>
    [Theory]
    [InlineData("globex")]
    [InlineData(KeyRingOptions.DefaultPartition)]
    public async Task RotatingAPartitionAFixedRingNeverKeeps_IsRefused(string partition)
    {
        var (rings, _, store) = CreateRings(TimeSpan.FromHours(1), new FakeTimeProvider(Now), null, "acme");

        var failure = Assert.Single(await Rotate(rings, partition));

        Assert.Equal(partition, failure.Key);
        Assert.IsType<ArgumentException>(failure.Value);
        Assert.Empty(store.Entries);
    }

    /// <summary>
    /// The unnamed partition of a ring whose partitions come and go is refused, as adoption into it is: no issuer is
    /// served from it, and nothing is written.
    /// </summary>
    [Fact]
    public async Task RotatingTheUnnamedPartition_OfARingWhosePartitionsComeAndGo_IsRefused()
    {
        var (rings, store) = RingsKeeping(Keeping("acme"), StubCustodian(_keyEncryptionKey));

        var failure = Assert.Single(await Rotate(rings, KeyRingOptions.DefaultPartition));

        Assert.IsType<ArgumentException>(failure.Value);
        Assert.Empty(store.Entries);
    }

    /// <summary>
    /// A partition of a ring whose partitions come and go is rotated in the store though this instance does not keep
    /// it, as a command run beside the service rotates one, and this instance does not start serving it.
    /// </summary>
    [Fact]
    public async Task RotatingAPartitionNotKept_OfARingWhosePartitionsComeAndGo_WritesItsKeys_AndLeavesItUnserved()
    {
        var (rings, store) = RingsKeeping(Keeping("acme"), StubCustodian(_keyEncryptionKey));

        // The service minted the partition's key; this instance never kept it
        await rings.Registry.Built("globex").RefreshAsync(
            new PartitionedKeyRingStore(store, "globex"),
            TestContext.Current.CancellationToken);

        Assert.Empty(await Rotate(rings, "globex"));

        // The period's key and the rotated one
        Assert.Equal(2, store.Entries.Count(entry => entry.Id.StartsWith("globex.", StringComparison.Ordinal)));
        Assert.Throws<InvalidOperationException>(() => rings.For("globex"));
    }

    /// <summary>
    /// A rotation stopped before it starts mints nothing and reports every partition it was asked for as canceled.
    /// </summary>
    [Fact]
    public async Task ACanceledRotation_MintsNothing_AndReportsEveryPartition()
    {
        var store = new FakeStore();
        var rings = Instance(store, new FakeTimeProvider(Now));

        var failures = await rings.Rings.RotateAsync(["acme", "globex"], new CancellationToken(canceled: true));

        Assert.Equal(["acme", "globex"], failures.Keys.Order(StringComparer.Ordinal));
        Assert.All(failures.Values, failure => Assert.IsAssignableFrom<OperationCanceledException>(failure));
        Assert.Empty(store.Entries);
    }

    /// <summary>
    /// A host's command reaches the rotation through the container it builds beside the service, with no refresh
    /// service started.
    /// </summary>
    [Fact]
    public async Task ARotation_ReachesTheStore_ThroughTheContainer_WithNoRefreshServiceStarted()
    {
        var store = new FakeStore();
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddJsonWebTokens();
        services.AddSingleton(StubCustodian(_keyEncryptionKey));
        services.AddSingleton<IKeyRingStore>(store);
        services.AddSingleton<TimeProvider>(new FakeTimeProvider(Now));
        services.ComposeExternalKeyBackends();
        services.AddKeyRing(new MintedKeys { KeyEncryptionKeyName = KeyEncryptionKeyName });
        await using var provider = services.BuildServiceProvider();

        // What the service minted before the command runs
        await provider.GetRequiredService<IKeyRing>().RefreshAsync(TestContext.Current.CancellationToken);

        var failures = await provider.GetRequiredService<IKeyRings>()
            .RotateAsync([KeyRingOptions.DefaultPartition], TestContext.Current.CancellationToken);

        Assert.Empty(failures);
        Assert.Equal(2, IdsOf(store, PublicKeyUsages.Signature).Length);
    }
}
