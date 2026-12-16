// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Diagnostics;
using Abblix.Jwt.ExternalKeys;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Moq;
using Xunit;

namespace Abblix.Jwt.UnitTests;

// The custodian is a stub unwrapping in memory, while the crypto is the library's own JWE path.
public sealed partial class KeyRingTests : IDisposable
{
    private const string KeyEncryptionKeyName = "oidc-kek";

    // The JWE seam resolves its keyed algorithms from the provider on every call, so the provider must outlive
    // the ring it built. Kept here and disposed with the test rather than at the end of the factory.
    private readonly List<ServiceProvider> _providers = [];

    // One KEK per test, shared by every ring it builds: pods look at ONE custodian, so a key sealed by one pod
    // must open on another. A KEK per ring would make that impossible and hide the very thing under test.
    private readonly JsonWebKey _keyEncryptionKey =
        JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Encryption, EncryptionAlgorithms.KeyManagement.RsaOaep256)
            with { KeyId = $"{KeyEncryptionKeyName}:1" };

    public void Dispose()
    {
        foreach (var provider in _providers)
            provider.Dispose();
    }
    private static readonly DateTimeOffset Now = new(2026, 7, 17, 12, 0, 0, TimeSpan.Zero);

    private static TimeSpan AnnouncementOf(TimeSpan propagation)
        => new KeyRingOptions { KeyRolloverPropagation = propagation }.AnnouncementPeriod;

    private static readonly TimeSpan PollInterval = TimeSpan.FromMilliseconds(50);

    // Loads counts failing and hanging loads too, since those tests assert that the loop asks again.
    private sealed class FakeStore : IKeyRingStore
    {
        public List<StoredKey> Entries { get; } = [];

        public Exception? FailWith { get; set; }

        public int FailingLoads { get; set; }

        // Added between this pod's load and its next write.
        public List<StoredKey> AddedByAnotherPod { get; } = [];

        public bool BlockUntilCancelled { get; set; }

        public int? WritesBeforeFailure { get; set; }

        // A store may list its entries in an order of its own.
        public bool ListsInReverse { get; set; }

        // Some databases keep a creation time only to the nearest millisecond.
        public bool KeepsMilliseconds { get; set; }

        private int _loads;

        // Written on the timer's thread and read on the test's.
        public int Loads => Volatile.Read(ref _loads);

        public async Task<IReadOnlyList<StoredKey>> LoadAsync(CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _loads);

            if (BlockUntilCancelled)
                await Task.Delay(Timeout.Infinite, cancellationToken);

            if (FailWith is not null)
                throw FailWith;

            if (FailingLoads > 0)
            {
                FailingLoads--;
                throw new InvalidOperationException("the ring store did not answer this once");
            }

            return ListsInReverse ? Entries.AsEnumerable().Reverse().ToList() : Entries.ToList();
        }

        public Task<bool> TryAddAsync(StoredKey key, CancellationToken cancellationToken)
        {
            if (WritesBeforeFailure is { } remaining)
            {
                if (remaining == 0)
                {
                    WritesBeforeFailure = null;
                    throw new InvalidOperationException("the ring store did not take this write");
                }

                WritesBeforeFailure = remaining - 1;
            }

            Entries.AddRange(AddedByAnotherPod);
            AddedByAnotherPod.Clear();

            if (Entries.Any(entry => entry.Id == key.Id))
                return Task.FromResult(false);

            if (KeepsMilliseconds)
            {
                // Rounded to the nearest millisecond, as a database column of that precision rounds
                var milliseconds = Math.Round((double)key.CreatedAt.UtcTicks / TimeSpan.TicksPerMillisecond);
                key = key with
                {
                    CreatedAt = new DateTimeOffset((long)milliseconds * TimeSpan.TicksPerMillisecond, TimeSpan.Zero),
                };
            }

            Entries.Add(key);
            return Task.FromResult(true);
        }

        public Task RemoveAsync(string id, CancellationToken cancellationToken)
        {
            Entries.RemoveAll(entry => entry.Id == id);
            return Task.CompletedTask;
        }
    }

    private (KeyRing Ring, FakeStore Store) CreateRing(
        FakeStore? store = null,
        TimeSpan? propagation = null,
        DateTimeOffset? now = null,
        string? encryptionAlgorithm = null,
        TimeSpan? keepRetiredFor = null,
        TimeProvider? timeProvider = null,
        IReadOnlyList<JsonWebKey>? adoptedKeys = null,
        TimeSpan? rotateEvery = null)
    {
        store ??= new FakeStore();

        var services = new ServiceCollection();
        services.AddLogging();
        services.AddJsonWebTokens();
        services.AddSingleton(StubCustodian(_keyEncryptionKey));
        services.AddSingleton<KeyEnvelope>();

        // A stopped clock is enough for everything the ring decides from one instant; a test driving the refresh
        // timer passes a clock it can advance, and the ring must read the same one so the two agree on now.
        services.AddSingleton(timeProvider ?? new FakeTimeProvider(now ?? Now));
        services.AddSingleton(
            Options.Create(new KeyRingOptions { KeyRolloverPropagation = propagation ?? TimeSpan.FromHours(1) }));

        // Opening an envelope is a custodian unwrap, so the external decryption backend must be on the seam: the
        // KEK is public-only, and that is what routes its unwrap out of process.
        services.ComposeExternalKeyBackends();
        var provider = services.BuildServiceProvider();
        _providers.Add(provider);

        var policy = new MintedKeys
        {
            KeyEncryptionKeyName = KeyEncryptionKeyName,
            RotateEvery = rotateEvery ?? TimeSpan.FromDays(30),
            EncryptionAlgorithm = encryptionAlgorithm,
            KeepRetiredFor = keepRetiredFor,
            AdoptedKeys = Adopted(KeyRingOptions.DefaultPartition, adoptedKeys),
        };
        var steps = new KeyRingRefreshBuilder(provider, policy);
        var partitions = new OptionsKeyRingPartitions(provider.GetRequiredService<IOptions<KeyRingOptions>>());
        var setup = new KeyRingSetup(policy, partitions, store);
        var check = new KeyRingStartupCheck(setup, provider.GetRequiredService<IKeyCustodian>());
        var ring = new KeyRing(store, steps.Refresh, steps.Schedule, KeyRingOptions.DefaultPartition, check);

        return (ring, store);
    }

    private (KeyRingParts Rings, KeyRing Ring, FakeStore Store) CreateRings(
        TimeSpan propagation,
        TimeProvider time,
        IReadOnlyDictionary<string, IReadOnlyList<JsonWebKey>>? adoptedKeys = null,
        params string[] partitions)
    {
        var store = new FakeStore();

        var services = new ServiceCollection();
        services.AddLogging();
        services.AddJsonWebTokens();
        services.AddSingleton(StubCustodian(_keyEncryptionKey));
        services.ComposeExternalKeyBackends();
        services.AddSingleton<KeyEnvelope>();
        services.AddSingleton(time);
        var options = Options.Create(new KeyRingOptions
        {
            KeyRolloverPropagation = propagation,
            Partitions = partitions.Length == 0 ? [KeyRingOptions.DefaultPartition] : partitions,
        });
        services.AddSingleton(options);
        var provider = services.BuildServiceProvider();
        _providers.Add(provider);

        var rings = new KeyRingParts(
            provider,
            new MintedKeys
            {
                KeyEncryptionKeyName = KeyEncryptionKeyName,
                RotateEvery = TimeSpan.FromDays(30),
                AdoptedKeys = adoptedKeys ?? new Dictionary<string, IReadOnlyList<JsonWebKey>>(),
            },
            store,
            new OptionsKeyRingPartitions(options));
        return (rings, rings.Ring(options.Value.Partitions.First()), store);
    }

    [Fact]
    public async Task TwoPartitions_MintKeysOfTheirOwn_IntoOneStore()
    {
        var (rings, _, store) = CreateRings(TimeSpan.FromHours(1), new FakeTimeProvider(Now), null, "acme", "globex");

        foreach (var (_, ring, source) in rings.BeginRound())
            await ring.RefreshAsync(source, TestContext.Current.CancellationToken);

        var acme = rings.For("acme").Get(PublicKeyUsages.Signature, includePrivateKeys: false).Single();
        var globex = rings.For("globex").Get(PublicKeyUsages.Signature, includePrivateKeys: false).Single();
        Assert.NotEqual(acme.ComputeJwkThumbprintBase64Url(), globex.ComputeJwkThumbprintBase64Url());
        Assert.Contains(store.Entries, entry => entry.Id.StartsWith("acme.", StringComparison.Ordinal));
        Assert.Contains(store.Entries, entry => entry.Id.StartsWith("globex.", StringComparison.Ordinal));
    }

    [Fact]
    public async Task TheRefreshService_BringsUpEveryPartition_AtStartup()
    {
        var propagation = TimeSpan.FromHours(1);
        var time = new FakeTimeProvider(Now);
        var (rings, _, _) = CreateRings(propagation, time, null, "acme", "globex");
        var service = new KeyRingRefreshService(
            new RecordingLogger<KeyRingRefreshService>(),
            rings.Check,
            rings.Rounds,
            time);

        await service.StartAsync(TestContext.Current.CancellationToken);
        await service.StopAsync(TestContext.Current.CancellationToken);

        Assert.NotEmpty(rings.For("acme").Get(PublicKeyUsages.Signature, includePrivateKeys: false));
        Assert.NotEmpty(rings.For("globex").Get(PublicKeyUsages.Signature, includePrivateKeys: false));
    }

    // The default partition reads only the entries no partition names.
    [Fact]
    public async Task APartitionsView_OfTheSharedStore_HoldsItsEntriesAlone()
    {
        var store = new FakeStore();
        var shared = new StoredKey { Id = "sig-RS256-1", Jwe = "default", CreatedAt = Now };
        var acmeOwn = new StoredKey { Id = "acme.sig-RS256-1", Jwe = "acme", CreatedAt = Now };
        store.Entries.AddRange([shared, acmeOwn]);
        var acme = new PartitionedKeyRingStore(store, "acme");
        var byDefault = new PartitionedKeyRingStore(store, KeyRingOptions.DefaultPartition);
        var ct = TestContext.Current.CancellationToken;

        Assert.Equal("acme", Assert.Single(await acme.LoadAsync(ct)) is { Id: "sig-RS256-1" } entry ? entry.Jwe : null);
        Assert.Equal("default", Assert.Single(await byDefault.LoadAsync(ct)).Jwe);

        Assert.True(await acme.TryAddAsync(new StoredKey { Id = "sig-RS256-2", Jwe = "new", CreatedAt = Now }, ct));
        Assert.Contains(store.Entries, stored => stored.Id == "acme.sig-RS256-2");

        await acme.RemoveAsync("sig-RS256-1", ct);
        Assert.DoesNotContain(store.Entries, stored => stored.Id == "acme.sig-RS256-1");
        Assert.Contains(store.Entries, stored => stored.Id == "sig-RS256-1");
    }

    private static Task<IReadOnlyDictionary<string, Exception>> Open(KeyRingParts rings, params string[] partitions)
        => rings.OpenAsync(partitions, TestContext.Current.CancellationToken);

    // The clock of the rings RingsKeeping builds, which a test moves on
    private readonly FakeTimeProvider _ringsTime = new(Now);

    private (KeyRingParts Rings, FakeStore Store) RingsKeeping(
        IKeyRingPartitions kept,
        IKeyCustodian custodian,
        IReadOnlyDictionary<string, IReadOnlyList<JsonWebKey>>? adoptedKeys = null)
    {
        var store = new FakeStore();
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddJsonWebTokens();
        services.AddSingleton(custodian);
        services.ComposeExternalKeyBackends();
        services.AddSingleton<KeyEnvelope>();
        services.AddSingleton<TimeProvider>(_ringsTime);
        services.AddSingleton(Options.Create(new KeyRingOptions()));
        var provider = services.BuildServiceProvider();
        _providers.Add(provider);

        var policy = new MintedKeys
        {
            KeyEncryptionKeyName = KeyEncryptionKeyName,
            AdoptedKeys = adoptedKeys ?? new Dictionary<string, IReadOnlyList<JsonWebKey>>(),
        };
        return (new KeyRingParts(provider, policy, store, kept), store);
    }

    private static IKeyRingPartitions Keeping(params string[] partitions)
    {
        var kept = new Mock<IKeyRingPartitions>();
        kept.Setup(p => p.Kept).Returns(partitions);
        return kept.Object;
    }

    // A party trusting one partition's keys must not be able to verify another partition's tokens.
    [Fact]
    public async Task AdoptedKeys_AreTakenOnlyIntoThePartitionTheyAreAddressedTo()
    {
        var adopted = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature);

        var (rings, _, _) = CreateRings(
            TimeSpan.FromHours(1), new FakeTimeProvider(Now), Adopted("acme", [adopted]), "acme", "globex");

        foreach (var (_, ring, source) in rings.BeginRound())
            await ring.RefreshAsync(source, TestContext.Current.CancellationToken);

        var thumbprint = adopted.ComputeJwkThumbprintBase64Url();
        Assert.Contains(
            rings.For("acme").Get(PublicKeyUsages.Signature, includePrivateKeys: false),
            key => key.ComputeJwkThumbprintBase64Url() == thumbprint);
        Assert.DoesNotContain(
            rings.For("globex").Get(PublicKeyUsages.Signature, includePrivateKeys: false),
            key => key.ComputeJwkThumbprintBase64Url() == thumbprint);
    }

    private static IReadOnlyDictionary<string, IReadOnlyList<JsonWebKey>> Adopted(
        string partition,
        IReadOnlyList<JsonWebKey>? keys)
        => keys is { Count: > 0 }
            ? new Dictionary<string, IReadOnlyList<JsonWebKey>> { [partition] = keys }
            : new Dictionary<string, IReadOnlyList<JsonWebKey>>();

    // A ring keeping no partition would not meet the key-encryption key until one opens, so the start asks.
    [Fact]
    public async Task AKeyEncryptionKeyTheCustodianDoesNotHold_RefusesTheStart()
    {
        var custodian = new Mock<IKeyCustodian>();
        custodian.Setup(c => c.ServesKeyManagement(It.IsAny<string>())).Returns(true);
        custodian
            .Setup(c => c.GetKeyVersionsAsync(KeyEncryptionKeyName, It.IsAny<CancellationToken>()))
            .Returns(AsyncEnumerable.Empty<KeyVersion>());
        var (rings, _) = RingsKeeping(Keeping(), custodian.Object);

        await Assert.ThrowsAsync<InvalidOperationException>(
            () => rings.CheckKeyEncryptionKeyAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task OpeningAPartition_MintsItsFirstKey_AndServesIt()
    {
        var (rings, _, store) = CreateRings(TimeSpan.FromHours(1), new FakeTimeProvider(Now), null, "acme");

        Assert.Empty(await Open(rings, "globex"));

        Assert.NotEmpty(rings.For("globex").Get(PublicKeyUsages.Signature, false));
        Assert.Contains(store.Entries, stored => stored.Id.StartsWith("globex.", StringComparison.Ordinal));
    }

    // A server starting with many tenants must read the store once, not twice for each.
    [Fact]
    public async Task PartitionsOpenedTogether_ReadTheStoreOnce()
    {
        var (rings, _, store) = CreateRings(TimeSpan.FromHours(1), new FakeTimeProvider(Now), null, "acme");
        var before = store.Loads;

        Assert.Empty(await Open(rings, "globex", "initech", "umbrella"));

        Assert.Equal(before + 1, store.Loads);
    }

    [Fact]
    public async Task AFailedOpening_IsNotServed_AndIsTriedAgain()
    {
        var (rings, _, store) = CreateRings(TimeSpan.FromHours(1), new FakeTimeProvider(Now), null, "acme");

        store.FailingLoads = 1;
        Assert.Equal("globex", Assert.Single(await Open(rings, "globex", "initech")).Key);
        Assert.Throws<InvalidOperationException>(() => rings.For("globex"));
        Assert.NotEmpty(rings.For("initech").Get(PublicKeyUsages.Signature, false));

        Assert.Empty(await Open(rings, "globex"));
        Assert.NotEmpty(rings.For("globex").Get(PublicKeyUsages.Signature, false));
    }

    // A tenant dropped and served again has a ring that missed its refreshes, so opening it refreshes it first.
    [Fact]
    public async Task OpeningARingNoLongerCurrent_RefreshesIt_AndACurrentOneIsLeftAsItIs()
    {
        var (rings, store) = RingsKeeping(Keeping("acme"), StubCustodian(_keyEncryptionKey));
        Assert.Empty(await Open(rings, "acme", "globex"));

        var halfPeriod = new KeyRingOptions().RefreshPeriod / 2;
        var before = store.Loads;
        _ringsTime.Advance(halfPeriod - TimeSpan.FromSeconds(1));
        Assert.Empty(await Open(rings, "acme", "globex"));
        Assert.Equal(before, store.Loads);

        _ringsTime.Advance(TimeSpan.FromSeconds(1));
        Assert.Empty(await Open(rings, "acme", "globex"));
        Assert.Equal(before + 1, store.Loads);
    }

    // Openings that never fit in their time still have to bring some partitions up each time.
    [Fact]
    public async Task AnOpeningStoppedPartWay_KeepsWhatItOpened()
    {
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        var listings = 0;
        var custodian = new Mock<IKeyCustodian>();
        custodian.Setup(c => c.ServesKeyManagement(It.IsAny<string>())).Returns(true);
        custodian
            .Setup(c => c.GetKeyVersionsAsync(KeyEncryptionKeyName, It.IsAny<CancellationToken>()))
            .Returns(() =>
            {
                // A partition minting its first key lists the versions twice, to seal the key and to open it, so
                // the third listing is the second partition's, where the time runs out
                if (++listings == 3)
                {
                    stop.Cancel();
                    stop.Token.ThrowIfCancellationRequested();
                }

                return new[] { new KeyVersion(_keyEncryptionKey.Sanitize(false), Now.AddDays(-100)) }
                    .ToAsyncEnumerable();
            });
        custodian
            .Setup(c => c.UnwrapKeyAsync(
                _keyEncryptionKey.KeyId!, It.IsAny<string>(), It.IsAny<JsonWebTokenHeader>(), It.IsAny<byte[]>(),
                It.IsAny<CancellationToken>()))
            .Returns((string _, string algorithm, JsonWebTokenHeader _, byte[] encryptedKey, CancellationToken _) =>
                Task.FromResult<byte[]?>(UnwrapLocally((RsaJsonWebKey)_keyEncryptionKey, algorithm, encryptedKey)));
        var (rings, _) = RingsKeeping(Keeping(), custodian.Object);

        var failures = await rings.OpenAsync(["acme", "globex", "initech"], stop.Token);

        Assert.Equal(["globex", "initech"], failures.Keys.Order());
        Assert.NotEmpty(rings.For("acme").Get(PublicKeyUsages.Signature, false));

        // Once stopped, the opening asks the custodian nothing more for the partitions it did not reach
        Assert.Equal(3, listings);
    }

    // A server opening its tenants before the ring starts must not open every key twice.
    [Fact]
    public async Task TheFirstRound_LeavesOutThePartitionsAlreadyOpened()
    {
        var (rings, _) = RingsKeeping(Keeping("acme", "globex"), StubCustodian(_keyEncryptionKey));
        Assert.Empty(await Open(rings, "acme"));

        Assert.Equal(["globex"], rings.BeginRound(exceptOpened: true).Select(entry => entry.Partition));
        Assert.Equal(["acme", "globex"], rings.BeginRound().Select(entry => entry.Partition));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void PartitionsTheHostRegisters_AreTheOnesRefreshed(bool registeredFirst)
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddJsonWebTokens();
        services.AddSingleton(StubCustodian(_keyEncryptionKey));
        services.AddSingleton<IKeyRingStore>(new FakeStore());
        services.ComposeExternalKeyBackends();
        if (registeredFirst)
            services.AddSingleton(Keeping("globex"));

        services.AddKeyRing(new MintedKeys { KeyEncryptionKeyName = KeyEncryptionKeyName });
        if (!registeredFirst)
            services.AddSingleton(Keeping("globex"));

        using var provider = services.BuildServiceProvider();

        var round = provider.GetRequiredService<KeyRingRounds>().BeginRound();
        Assert.Equal(["globex"], round.Select(entry => entry.Partition));
    }

    // A partition names its entries in every store, so a name only some stores accept is refused.
    [Theory]
    [InlineData("tenants/acme")]
    [InlineData("acme.eu")]
    public async Task OpeningAPartitionNamedWithCharactersAStoreMayRefuse_IsRefused(string partition)
    {
        var (rings, _, _) = CreateRings(TimeSpan.FromHours(1), new FakeTimeProvider(Now), null, "acme");

        Assert.IsType<ArgumentException>(Assert.Single(await Open(rings, partition)).Value);
    }

    [Fact]
    public void APartitionTheRingDoesNotKeep_IsRefused()
    {
        var (rings, _, _) = CreateRings(TimeSpan.FromHours(1), new FakeTimeProvider(Now), null, "acme");

        var exception = Assert.Throws<InvalidOperationException>(() => rings.For("globex"));
        Assert.Contains("keeps no partition 'globex'", exception.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("tenants/acme")]
    [InlineData("acme.eu")]
    public void APartitionNamedWithCharactersAStoreMayRefuse_IsRefused(string partition)
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddJsonWebTokens();
        services.AddSingleton(StubCustodian(_keyEncryptionKey));
        services.AddSingleton<IKeyRingStore>(new FakeStore());
        services.ComposeExternalKeyBackends();
        services.AddKeyRing(new MintedKeys { KeyEncryptionKeyName = KeyEncryptionKeyName });
        services.Configure<KeyRingOptions>(ring => ring.Partitions = [partition]);
        using var provider = services.BuildServiceProvider();

        Assert.Throws<OptionsValidationException>(() => provider.GetRequiredService<IOptions<KeyRingOptions>>().Value);
    }

    private static IKeyCustodian StubCustodian(JsonWebKey keyEncryptionKey)
    {
        var custodian = new Mock<IKeyCustodian>();
        custodian.Setup(c => c.ServesKeyManagement(It.IsAny<string>())).Returns(true);

        custodian
            .Setup(c => c.GetKeyVersionsAsync(KeyEncryptionKeyName, It.IsAny<CancellationToken>()))
            .Returns(new[] { new KeyVersion(keyEncryptionKey.Sanitize(false), Now.AddDays(-100)) }.ToAsyncEnumerable());

        custodian
            .Setup(c => c.UnwrapKeyAsync(
                keyEncryptionKey.KeyId!, It.IsAny<string>(), It.IsAny<JsonWebTokenHeader>(), It.IsAny<byte[]>(),
                It.IsAny<CancellationToken>()))
            .Returns((string _, string algorithm, JsonWebTokenHeader _, byte[] encryptedKey, CancellationToken _) =>
                Task.FromResult<byte[]?>(UnwrapLocally((RsaJsonWebKey)keyEncryptionKey, algorithm, encryptedKey)));

        return custodian.Object;
    }

    private static byte[] UnwrapLocally(RsaJsonWebKey keyEncryptionKey, string algorithm, byte[] encryptedKey)
    {
        using var rsa = System.Security.Cryptography.RSA.Create();
        rsa.ImportParameters(keyEncryptionKey.ToRsaParameters());

        var padding = algorithm == EncryptionAlgorithms.KeyManagement.RsaOaep256
            ? System.Security.Cryptography.RSAEncryptionPadding.OaepSHA256
            : System.Security.Cryptography.RSAEncryptionPadding.OaepSHA1;

        return rsa.Decrypt(encryptedKey, padding);
    }

    [Fact]
    public async Task MintsASigningKey_SealsIt_AndOpensItBackWithItsPrivateHalf()
    {
        var (ring, store) = CreateRing();

        await ring.RefreshAsync(TestContext.Current.CancellationToken);

        // The ring holds ciphertext, never a secret: what is shared is a JWE, and the store cannot read it.
        var entry = Assert.Single(store.Entries);
        Assert.Equal(5, entry.Jwe.Split('.').Length);

        // What comes back out is a usable signing key, which is the whole placement: the in-process signer owns it.
        var key = Assert.Single(ring.Get(PublicKeyUsages.Signature, includePrivateKeys: true));
        Assert.True(key.HasPrivateKey);
        Assert.Equal(SigningAlgorithms.RS256, key.Algorithm);
    }

    [Fact]
    public async Task PublishingNeverCarriesThePrivateHalf()
    {
        var (ring, _) = CreateRing();

        await ring.RefreshAsync(TestContext.Current.CancellationToken);

        // Not sharing the key is necessary but not sufficient: the other leak channel is publication.
        var published = Assert.Single(ring.Get(PublicKeyUsages.Signature, includePrivateKeys: false));
        Assert.True(published.HasPublicKey);
        Assert.False(published.HasPrivateKey);
    }

    // A stopped ring keeps serving valid keys and nothing else goes red; the newest key's age shows it.
    [Fact]
    public async Task ReportsWhenItsNewestKeyAppeared()
    {
        var (ring, _) = CreateRing();

        // Before it has loaded anything there is no key and so no such moment, which is not the same answer as
        // a moment long past: a host asking at startup must not read it as a rotation that stopped.
        Assert.Null(ring.NewestKeyCreatedAt(PublicKeyUsages.Signature));

        await ring.RefreshAsync(TestContext.Current.CancellationToken);

        Assert.Equal(Now, ring.NewestKeyCreatedAt(PublicKeyUsages.Signature));
    }

    // Needs two keys and two roles: one key makes newest equal oldest, one role hides a role-blind reader.
    [Fact]
    public async Task ReportsTheNewestKeyOfTheRoleAsked()
    {
        var later = Now.AddDays(40);
        var time = new FakeTimeProvider(Now);
        var (ring, _) = CreateRing(encryptionAlgorithm: EncryptionAlgorithms.KeyManagement.RsaOaep, timeProvider: time);

        await ring.RefreshAsync(TestContext.Current.CancellationToken);
        time.SetUtcNow(later);
        await ring.RefreshAsync(TestContext.Current.CancellationToken);

        // Two keys per role by now, so the answer is the rotation that just happened rather than the one
        // before it.
        Assert.Equal(later, ring.NewestKeyCreatedAt(PublicKeyUsages.Signature));

        // And a ring that mints for one role only answers about that role, so a reader ignoring the role would
        // hand back the signing rotation when asked about encryption.
        var (signingOnly, _) = CreateRing();
        await signingOnly.RefreshAsync(TestContext.Current.CancellationToken);

        Assert.Equal(Now, signingOnly.NewestKeyCreatedAt(PublicKeyUsages.Signature));
        Assert.Null(signingOnly.NewestKeyCreatedAt(PublicKeyUsages.Encryption));
    }

    [Fact]
    public async Task AnUnreachableStore_DoesNotChangeWhatTheRingReports()
    {
        var (ring, store) = CreateRing();
        await ring.RefreshAsync(TestContext.Current.CancellationToken);

        store.FailWith = new InvalidOperationException("the custodian is unreachable");
        await Assert.ThrowsAsync<InvalidOperationException>(
            () => ring.RefreshAsync(TestContext.Current.CancellationToken));

        Assert.Equal(Now, ring.NewestKeyCreatedAt(PublicKeyUsages.Signature));
    }

    [Fact]
    public async Task MintsNothingNew_WhenThePeriodAlreadyHasAKey()
    {
        var (ring, store) = CreateRing();

        await ring.RefreshAsync(TestContext.Current.CancellationToken);
        await ring.RefreshAsync(TestContext.Current.CancellationToken);

        // The period id is derived, not random, so a second refresh recognizes the period is served.
        Assert.Single(store.Entries);
    }

    [Fact]
    public async Task SecondPodTakesTheWinnersKey_WhenBothMintTheSamePeriod()
    {
        var shared = new FakeStore();
        var (first, _) = CreateRing(shared);
        var (second, _) = CreateRing(shared);

        await first.RefreshAsync(TestContext.Current.CancellationToken);
        await second.RefreshAsync(TestContext.Current.CancellationToken);

        // Exactly one key exists for the period: the loser discards what it generated rather than adding a second
        // key that only it could publish.
        var entry = Assert.Single(shared.Entries);

        var fromFirst = Assert.Single(first.Get(PublicKeyUsages.Signature, includePrivateKeys: false));
        var fromSecond = Assert.Single(second.Get(PublicKeyUsages.Signature, includePrivateKeys: false));
        Assert.Equal(fromFirst.KeyId, fromSecond.KeyId);
        Assert.Equal(entry.CreatedAt, Now.Subtract(Now - entry.CreatedAt));
    }

    [Fact]
    public async Task AFreshKeyIsAnnouncedBeforeItSigns_HoweverLongItsPeriodHasBeenRunning()
    {
        var shared = new FakeStore();
        var (first, _) = CreateRing(shared);
        await first.RefreshAsync(TestContext.Current.CancellationToken);

        // Minted late: dated by its period start it would be born already announced, and sign before any client
        // had fetched it.
        var lateInThePeriod = Now.AddDays(31);
        var (second, _) = CreateRing(shared, now: lateInThePeriod);
        await second.RefreshAsync(TestContext.Current.CancellationToken);

        // Produce-first: the leader is what the signer takes. The fresh key trails until it clears the window.
        var producing = second.Get(PublicKeyUsages.Signature, includePrivateKeys: false).First();
        var oldest = shared.Entries.MinBy(entry => entry.CreatedAt)!;

        Assert.Equal(2, shared.Entries.Count);
        Assert.Equal(oldest.CreatedAt, Now);
        Assert.Equal(lateInThePeriod, shared.Entries.MaxBy(entry => entry.CreatedAt)!.CreatedAt);

        // The still-announced key is not the one signing, so a stale client never meets a token it cannot verify.
        var afterWindow = CreateRing(shared, now: lateInThePeriod.AddHours(2)).Ring;
        await afterWindow.RefreshAsync(TestContext.Current.CancellationToken);
        Assert.NotEqual(
            producing.KeyId,
            afterWindow.Get(PublicKeyUsages.Signature, includePrivateKeys: false).First().KeyId);
    }

    [Fact]
    public async Task RetiresAKey_OnceItsSuccessorHasOutlivedTheTokensItSigned()
    {
        var shared = new FakeStore();
        var keepRetiredFor = TimeSpan.FromHours(1);

        // A key is safe to drop only once its successor has signed for the retention window, so the clock moves
        // three times.
        var (first, _) = CreateRing(shared, keepRetiredFor: keepRetiredFor);
        await first.RefreshAsync(TestContext.Current.CancellationToken);
        var original = Assert.Single(shared.Entries).Id;

        var (second, _) = CreateRing(shared, now: Now.AddDays(31), keepRetiredFor: keepRetiredFor);
        await second.RefreshAsync(TestContext.Current.CancellationToken);
        Assert.Equal(2, shared.Entries.Count);

        var (third, _) = CreateRing(shared, now: Now.AddDays(31).AddHours(4), keepRetiredFor: keepRetiredFor);
        await third.RefreshAsync(TestContext.Current.CancellationToken);

        // Gone from the store, not merely hidden: leaving it would grow the ring forever, and every entry costs a
        // custodian round-trip to open on each refresh.
        Assert.DoesNotContain(shared.Entries, entry => entry.Id == original);
    }

    [Fact]
    public async Task KeepsAPredecessor_WhileTheTokensItSignedCanStillBeAlive()
    {
        var shared = new FakeStore();

        var (first, _) = CreateRing(shared);
        await first.RefreshAsync(TestContext.Current.CancellationToken);

        // A rotation later, but well inside the retention window: the successor signs now, and yet the old key
        // must stay published, or every unexpired token it signed stops verifying.
        var justAfterRotation = Now.AddDays(31);
        var (later, _) = CreateRing(shared, now: justAfterRotation);
        await later.RefreshAsync(TestContext.Current.CancellationToken);

        Assert.Equal(2, shared.Entries.Count);
        Assert.Equal(2, later.Get(PublicKeyUsages.Signature, includePrivateKeys: false).Count());
    }

    [Fact]
    public async Task NeverRetiresTheOnlyKey_HoweverOldItIs()
    {
        var shared = new FakeStore();
        var (ring, _) = CreateRing(shared);
        await ring.RefreshAsync(TestContext.Current.CancellationToken);

        // Age alone retires nothing: a key retires when its SUCCESSOR takes over, and the newest key of a role
        // has none. Dropping it on age would leave the provider with no key to sign with at all.
        var (aged, _) = CreateRing(shared, now: Now.AddYears(5));
        await aged.RefreshAsync(TestContext.Current.CancellationToken);

        Assert.NotEmpty(aged.Get(PublicKeyUsages.Signature, includePrivateKeys: false));
    }

    [Fact]
    public async Task MintsAnEncryptionKey_OnlyWhenTheAlgorithmIsNamed()
    {
        var (without, _) = CreateRing();
        await without.RefreshAsync(TestContext.Current.CancellationToken);
        Assert.Empty(without.Get(PublicKeyUsages.Encryption, includePrivateKeys: false));

        var (with, _) = CreateRing(encryptionAlgorithm: EncryptionAlgorithms.KeyManagement.RsaOaep256);
        await with.RefreshAsync(TestContext.Current.CancellationToken);
        Assert.Single(with.Get(PublicKeyUsages.Encryption, includePrivateKeys: false));
    }

    // RFC 7517 section 4.2 makes use optional and single-valued, so a key that signs and encrypts omits it.
    // Reading its absence as no role would drop such keys from the published set.
    [Fact]
    public async Task AKeyNamingNoRole_ServesBoth()
    {
        var store = new FakeStore();
        var (ring, _) = CreateRing(store);

        await AddUnrestrictedKey(store, "adopted", Now);
        await ring.RefreshAsync(TestContext.Current.CancellationToken);

        Assert.Contains(
            ring.Get(PublicKeyUsages.Signature, includePrivateKeys: false),
            key => key.KeyId == "unrestricted");

        Assert.Contains(
            ring.Get(PublicKeyUsages.Encryption, includePrivateKeys: false),
            key => key.KeyId == "unrestricted");
    }

    // A key is kept while any role it serves still needs it.
    [Fact]
    public async Task AKeyNamingNoRole_OutlivesASuccessorInOneRoleOnly()
    {
        var store = new FakeStore();

        // The ring mints signing keys only - no encryption algorithm is named - so the unrestricted key is the
        // one and only key the encryption role has.
        await AddUnrestrictedKey(store, "adopted", Now.AddDays(-400));

        var (ring, _) = CreateRing(store, now: Now);
        await ring.RefreshAsync(TestContext.Current.CancellationToken);

        Assert.Contains(
            ring.Get(PublicKeyUsages.Encryption, includePrivateKeys: false),
            key => key.KeyId == "unrestricted");

        Assert.Contains(store.Entries, entry => entry.Id == "adopted");
    }

    // The control: once both roles have a successor past the window, the key leaves, so the ring does retire.
    [Fact]
    public async Task AKeyNamingNoRole_RetiresOnceBothRolesMovedOn()
    {
        var store = new FakeStore();
        await AddUnrestrictedKey(store, "adopted", Now.AddDays(-400));

        // Both roles mint here, so both gain a successor; then time passes far beyond window plus retention.
        var (ring, _) = CreateRing(
            store,
            now: Now,
            encryptionAlgorithm: EncryptionAlgorithms.KeyManagement.RsaOaep256);

        await ring.RefreshAsync(TestContext.Current.CancellationToken);

        var (later, _) = CreateRing(
            store,
            now: Now.AddDays(120),
            encryptionAlgorithm: EncryptionAlgorithms.KeyManagement.RsaOaep256);

        await later.RefreshAsync(TestContext.Current.CancellationToken);

        Assert.DoesNotContain(store.Entries, entry => entry.Id == "adopted");
    }

    private async Task AddUnrestrictedKey(FakeStore store, string entryId, DateTimeOffset createdAt)
    {
        var unrestricted = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256)
            with { Usage = null, KeyId = "unrestricted" };

        var services = new ServiceCollection();
        services.AddLogging();
        services.AddJsonWebTokens();
        services.AddSingleton(StubCustodian(_keyEncryptionKey));
        services.ComposeExternalKeyBackends();
        var provider = services.BuildServiceProvider();
        _providers.Add(provider);

        var envelope = new KeyEnvelope(provider.GetRequiredService<IJsonWebTokenEncryptor>());

        store.Entries.Add(new StoredKey
        {
            Id = entryId,
            Jwe = await envelope.SealAsync(
                unrestricted,
                _keyEncryptionKey,
                EncryptionAlgorithms.KeyManagement.RsaOaep256,
                EncryptionAlgorithms.ContentEncryption.Aes256Gcm,
                TestContext.Current.CancellationToken),
            CreatedAt = createdAt,
        });
    }

    // Why adoption exists: a key minted into an empty ring signs at once, before clients holding an older
    // JWKS have fetched it.
    [Fact]
    public async Task AnAdoptedKeyProduces_WhileTheKeyMintedBesideItIsStillAnnounced()
    {
        var existing = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256)
            with { KeyId = "from-certificate" };

        var (ring, store) = CreateRing(adoptedKeys: [existing]);

        await ring.RefreshAsync(TestContext.Current.CancellationToken);

        // Both are published - that is the overlap - and the adopted one leads, so it is the one signing.
        var published = ring.Get(PublicKeyUsages.Signature, includePrivateKeys: false).ToList();
        Assert.Equal(2, published.Count);
        Assert.Equal("from-certificate", published[0].KeyId);

        // The store holds ciphertext for the adopted key too: it is sealed on the way in like any other entry.
        var adopted = Assert.Single(store.Entries, entry => entry.Id.StartsWith("adopted-"));
        Assert.Equal(5, adopted.Jwe.Split('.').Length);
    }

    // The control, and why adoption dates the key backwards: after the announcement the minted key takes over.
    [Fact]
    public async Task TheMintedKeyTakesOver_OnceItsAnnouncementHasPassed()
    {
        var existing = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256)
            with { KeyId = "from-certificate" };

        var propagation = TimeSpan.FromHours(1);
        var store = new FakeStore();
        var (ring, _) = CreateRing(store, propagation: propagation, adoptedKeys: [existing]);
        await ring.RefreshAsync(TestContext.Current.CancellationToken);

        var (later, _) = CreateRing(
            store, propagation: propagation, now: Now + AnnouncementOf(propagation) + TimeSpan.FromMinutes(1));
        await later.RefreshAsync(TestContext.Current.CancellationToken);

        var published = later.Get(PublicKeyUsages.Signature, includePrivateKeys: false).ToList();
        Assert.Equal(2, published.Count);
        Assert.NotEqual("from-certificate", published[0].KeyId);
        Assert.Contains(published, key => key.KeyId == "from-certificate");
    }

    // Leaving the adoption call in a host's registration is harmless: a retired key does not come back.
    [Fact]
    public async Task AnAdoptedKeyIsNotTakenAgain_OnceTheRingHoldsAMintedKey()
    {
        var existing = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256)
            with { KeyId = "from-certificate" };

        var store = new FakeStore();
        var (ring, _) = CreateRing(store, adoptedKeys: [existing]);
        await ring.RefreshAsync(TestContext.Current.CancellationToken);

        // Stands in for the day the adopted key retires: the ring still holds the minted key, so it is not empty.
        var adopted = Assert.Single(store.Entries, entry => entry.Id.StartsWith("adopted-"));
        store.Entries.Remove(adopted);

        await ring.RefreshAsync(TestContext.Current.CancellationToken);

        Assert.DoesNotContain(store.Entries, entry => entry.Id.StartsWith("adopted-"));
    }

    // Dated backwards it would be the active key, leaving a server that publishes a full ring and cannot sign.
    [Fact]
    public async Task AKeyWithNoPrivateHalfIsRefused()
    {
        var publicOnly = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256)
            .Sanitize(includePrivateKeys: false) with { KeyId = "public-only" };

        var (ring, _) = CreateRing(adoptedKeys: [publicOnly]);

        var refusal = await Assert.ThrowsAsync<InvalidOperationException>(
            () => ring.RefreshAsync(TestContext.Current.CancellationToken));

        Assert.Contains("public-only", refusal.Message);
    }

    // Anything stored first would leave the ring non-empty, so the next refresh adopts nothing and reports
    // no error.
    [Fact]
    public async Task AKeyWithNoPrivateHalf_LeavesNothingAdopted()
    {
        var complete = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256)
            with { KeyId = "complete" };
        var publicOnly = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256)
            .Sanitize(includePrivateKeys: false) with { KeyId = "public-only" };

        var (ring, store) = CreateRing(adoptedKeys: [complete, publicOnly]);

        await Assert.ThrowsAsync<InvalidOperationException>(
            () => ring.RefreshAsync(TestContext.Current.CancellationToken));

        Assert.Empty(store.Entries);
    }

    // An RSA key with a private exponent and no modulus passes the private-half check, yet the thumbprint
    // that names its entry needs the modulus.
    [Fact]
    public async Task AKeyThatCannotBeNamed_LeavesNothingAdopted()
    {
        var complete = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256)
            with { KeyId = "complete" };
        var noModulus = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256)
            with { KeyId = "no-modulus", Modulus = null };

        var (ring, store) = CreateRing(adoptedKeys: [complete, noModulus]);

        await Assert.ThrowsAsync<InvalidOperationException>(
            () => ring.RefreshAsync(TestContext.Current.CancellationToken));

        Assert.Empty(store.Entries);
    }

    // A ring holding adopted keys and nothing minted must not take that for the end of adoption: the rest of
    // the set would be lost silently.
    [Fact]
    public async Task AnAdoptedSetWrittenPartway_IsCompletedByTheNextRefresh()
    {
        var first = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256)
            with { KeyId = "first" };
        var second = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256)
            with { KeyId = "second" };

        var store = new FakeStore { WritesBeforeFailure = 1 };
        var (ring, _) = CreateRing(store, adoptedKeys: [first, second]);

        await Assert.ThrowsAsync<InvalidOperationException>(
            () => ring.RefreshAsync(TestContext.Current.CancellationToken));
        Assert.Single(store.Entries);

        await ring.RefreshAsync(TestContext.Current.CancellationToken);

        var published = ring.Get(PublicKeyUsages.Signature, includePrivateKeys: false).Select(key => key.KeyId);
        Assert.Contains("first", published);
        Assert.Contains("second", published);
    }

    // Pods of this and the next release compute the same id: a change would mint a second key or skip a
    // rotation.
    [Fact]
    public async Task AMintedEntry_IsNamedAfterItsRoleAndThePeriodItsClockIsIn()
    {
        var (ring, store) = CreateRing();

        await ring.RefreshAsync(TestContext.Current.CancellationToken);

        // The test clock reads 2026-07-17T12:00Z, and a thirty-day grid counted from year one puts it in the period
        // that began 2026-07-04T00:00Z
        var minted = Assert.Single(store.Entries);
        Assert.Equal($"{PublicKeyUsages.Signature}-{SigningAlgorithms.RS256}-20260704T000000Z", minted.Id);
    }

    // Through the builder: a registration that reaches nobody reads exactly like one that works.
    [Fact]
    public async Task AdoptExistingKeys_ReachesTheRing_ThroughTheHostedService()
    {
        var existing = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256)
            with { KeyId = "from-certificate" };

        var store = new FakeStore();
        var time = new FakeTimeProvider(Now);

        var services = new ServiceCollection();
        services.AddLogging();
        services.AddJsonWebTokens();
        services.AddSingleton(StubCustodian(_keyEncryptionKey));
        services.AddSingleton<IKeyRingStore>(store);
        services.AddSingleton<TimeProvider>(time);
        services.ComposeExternalKeyBackends();
        services
            .AddKeyRing(new MintedKeys { KeyEncryptionKeyName = KeyEncryptionKeyName })
            .AdoptExistingKeys(existing);

        var provider = services.BuildServiceProvider();
        _providers.Add(provider);

        // Started the way a host starts it: every service's StartingAsync, then the first refresh in StartAsync,
        // which is the door production walks through.
        var hosted = provider.GetServices<IHostedService>().ToArray();
        foreach (var starting in hosted.OfType<IHostedLifecycleService>())
            await starting.StartingAsync(TestContext.Current.CancellationToken);

        foreach (var service in hosted)
            await service.StartAsync(TestContext.Current.CancellationToken);

        foreach (var service in hosted)
            await service.StopAsync(TestContext.Current.CancellationToken);

        var published = provider.GetRequiredService<IKeyRing>()
            .Get(PublicKeyUsages.Signature, includePrivateKeys: false).ToList();

        Assert.Equal(2, published.Count);
        Assert.Equal("from-certificate", published[0].KeyId);
    }

    // A second ring from its own factory would be kept current while the JWKS endpoint served the other one.
    [Fact]
    public void TheRefreshServiceResolves_OverTheRingEveryoneElseReads()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddJsonWebTokens();
        services.AddSingleton(StubCustodian(_keyEncryptionKey));
        services.AddSingleton<IKeyRingStore>(new FakeStore());
        services.ComposeExternalKeyBackends();
        services.AddKeyRing(new MintedKeys { KeyEncryptionKeyName = KeyEncryptionKeyName });

        var provider = services.BuildServiceProvider();
        _providers.Add(provider);

        Assert.Single(provider.GetServices<IHostedService>().OfType<KeyRingRefreshService>());
        Assert.Same(
            provider.GetRequiredService<IKeyRings>().For(KeyRingOptions.DefaultPartition),
            provider.GetRequiredService<IKeyRing>());
    }

    [Fact]
    public void TheSingleRing_OfARingKeepingAPartitionForEachIssuer_PointsToTheRingsOfTheIssuers()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddJsonWebTokens();
        services.AddSingleton(StubCustodian(_keyEncryptionKey));
        services.AddSingleton<IKeyRingStore>(new FakeStore());
        services.ComposeExternalKeyBackends();
        services.AddKeyRing(new MintedKeys { KeyEncryptionKeyName = KeyEncryptionKeyName });
        services.Configure<KeyRingOptions>(options => options.Partitions = ["acme", "globex"]);

        var provider = services.BuildServiceProvider();
        _providers.Add(provider);

        var refusal = Assert.Throws<InvalidOperationException>(() => provider.GetRequiredService<IKeyRing>());
        Assert.Contains($"{nameof(IKeyRings)}.{nameof(IKeyRings.For)}", refusal.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ARound_ReadsTheStoreOnce_ForEveryPartition()
    {
        var (rings, _, store) = CreateRings(TimeSpan.FromHours(1), new FakeTimeProvider(Now), null, "acme", "globex");
        var ct = TestContext.Current.CancellationToken;
        foreach (var (_, ring, source) in rings.BeginRound())
            await ring.RefreshAsync(source, ct);

        var loadsBefore = store.Loads;
        foreach (var (_, ring, source) in rings.BeginRound())
            await ring.RefreshAsync(source, ct);

        Assert.Equal(loadsBefore + 1, store.Loads);
    }

    // Such a refresh must see what other pods minted since the last round.
    [Fact]
    public async Task ARefreshAskedOutsideARound_ReadsTheStoreAfresh()
    {
        var (rings, _, store) = CreateRings(TimeSpan.FromHours(1), new FakeTimeProvider(Now), null, "acme", "globex");
        var ct = TestContext.Current.CancellationToken;
        foreach (var (_, ring, source) in rings.BeginRound())
            await ring.RefreshAsync(source, ct);

        var loadsBefore = store.Loads;
        await rings.For("acme").RefreshAsync(ct);
        await rings.For("acme").RefreshAsync(ct);

        Assert.Equal(loadsBefore + 2, store.Loads);
    }

    [Fact]
    public async Task AFailedRead_IsNotKeptForTheRestOfTheRound()
    {
        var (rings, _, store) = CreateRings(TimeSpan.FromHours(1), new FakeTimeProvider(Now), null, "acme", "globex");
        var ct = TestContext.Current.CancellationToken;
        store.FailingLoads = 1;
        var round = rings.BeginRound();

        await Assert.ThrowsAsync<InvalidOperationException>(() => round[0].Ring.RefreshAsync(round[0].Source, ct));
        await round[1].Ring.RefreshAsync(round[1].Source, ct);

        Assert.NotEmpty(rings.For("globex").Get(PublicKeyUsages.Signature, includePrivateKeys: false));
    }

    [Fact]
    public async Task APodLosingTheMintRace_HoldsTheWinnersKey_InTheSameRefresh()
    {
        var (winner, winnersStore) = CreateRing();
        await winner.RefreshAsync(TestContext.Current.CancellationToken);

        var store = new FakeStore();
        store.AddedByAnotherPod.AddRange(winnersStore.Entries);
        var (loser, _) = CreateRing(store);
        await loser.RefreshAsync(TestContext.Current.CancellationToken);

        Assert.Equal(
            Assert.Single(winner.Get(PublicKeyUsages.Signature, includePrivateKeys: false)).KeyId,
            Assert.Single(loser.Get(PublicKeyUsages.Signature, includePrivateKeys: false)).KeyId);
    }

    [Fact]
    public async Task RefreshLoop_RefreshesTheOtherPartitions_WhenOneCannotBeOpened()
    {
        var propagation = TimeSpan.FromHours(1);
        var time = new FakeTimeProvider(Now);
        var (rings, _, store) = CreateRings(propagation, time, null, "acme", "globex");
        var logger = new RecordingLogger<KeyRingRefreshService>();
        var service = new KeyRingRefreshService(
            logger,
            rings.Check,
            rings.Rounds,
            time);

        await service.StartAsync(TestContext.Current.CancellationToken);
        await ArmTheLoop(time, propagation / 2, store);

        // acme gets an entry nothing can open; globex loses its stored keys, so its next refresh mints again
        store.Entries.Add(new StoredKey { Id = "acme.unopenable", Jwe = "not a sealed key", CreatedAt = Now });
        store.Entries.RemoveAll(entry => entry.Id.StartsWith("globex.", StringComparison.Ordinal));

        time.Advance(propagation / 2);
        await WaitForErrors(logger, 1);

        // acme is refreshed first, so its failure is reported before globex's refresh has run
        const int MaxPolls = 100;
        for (var polls = 0; !GlobexMinted() && polls < MaxPolls; polls++)
            await Task.Delay(PollInterval, TestContext.Current.CancellationToken);

        await service.StopAsync(TestContext.Current.CancellationToken);

        Assert.Contains("'acme'", logger.Snapshot.Single(entry => entry.Level == LogLevel.Error).Message);
        Assert.True(GlobexMinted(), "The partition refreshed after the failing one was not refreshed.");

        bool GlobexMinted() => Array.Exists(
            store.Entries.ToArray(),
            entry => entry.Id.StartsWith("globex.", StringComparison.Ordinal));
    }

    // A store outage costs only freshness, while a faulted background service stops the host, so the loop
    // must not let the failure escape.
    [Fact]
    public async Task RefreshLoop_KeepsTicking_AfterTheStoreRefuses()
    {
        var propagation = TimeSpan.FromHours(1);
        var time = new FakeTimeProvider(Now);
        var (rings, ring, store) = CreateRings(propagation, time);
        var logger = new RecordingLogger<KeyRingRefreshService>();
        var service = new KeyRingRefreshService(
            logger,
            rings.Check,
            rings.Rounds,
            time);

        await service.StartAsync(TestContext.Current.CancellationToken);
        await ArmTheLoop(time, propagation / 2, store);
        var served = Assert.Single(ring.Get(PublicKeyUsages.Signature, includePrivateKeys: false)).KeyId;

        store.FailWith = new InvalidOperationException("the ring store is unreachable");
        var loadsBeforeOutage = store.Loads;

        // The tick that fails, then the tick after it. The second is the assertion that matters: an escaping
        // exception ends ExecuteAsync, so the loop would be gone and this load would never arrive.
        time.Advance(propagation / 2);
        await WaitForLoads(store, loadsBeforeOutage + 1);

        time.Advance(propagation / 2);
        await WaitForLoads(store, loadsBeforeOutage + 2);

        // A load is counted as it starts and its failure is logged after it throws, so the second report can
        // still be on its way when the count arrives.
        await WaitForErrors(logger, 2);

        Assert.False(service.ExecuteTask!.IsFaulted);
        Assert.Equal(served, Assert.Single(ring.Get(PublicKeyUsages.Signature, includePrivateKeys: false)).KeyId);
        Assert.Equal(2, logger.Errors);

        await service.StopAsync(TestContext.Current.CancellationToken);
    }

    // A canceled call on shutdown must not be logged as an error, or every pod restart writes one.
    [Fact]
    public async Task RefreshLoop_ReportsNothing_WhenShutdownCancelsARefreshInFlight()
    {
        var propagation = TimeSpan.FromHours(1);
        var time = new FakeTimeProvider(Now);
        var (rings, _, store) = CreateRings(propagation, time);
        var logger = new RecordingLogger<KeyRingRefreshService>();
        var service = new KeyRingRefreshService(
            logger,
            rings.Check,
            rings.Rounds,
            time);

        await service.StartAsync(TestContext.Current.CancellationToken);
        await ArmTheLoop(time, propagation / 2, store);

        // The next load hangs, so the refresh is still running when the host stops and its token is canceled.
        store.BlockUntilCancelled = true;
        var loadsBeforeStop = store.Loads;

        time.Advance(propagation / 2);
        await WaitForLoads(store, loadsBeforeStop + 1);

        await service.StopAsync(TestContext.Current.CancellationToken);

        Assert.Empty(logger.Snapshot);
    }

    // The loop body runs on its own thread, so real elapsed time bounds the wait and a stopped loop fails
    // instead of hanging the suite.
    private static async Task WaitForLoads(FakeStore store, int expected)
    {
        var waited = Stopwatch.StartNew();
        while (store.Loads < expected && waited.Elapsed < TimeSpan.FromSeconds(10))
            await Task.Delay(10, TestContext.Current.CancellationToken);

        Assert.True(store.Loads >= expected, $"Expected at least {expected} loads, the store saw {store.Loads}.");
    }

    private static async Task WaitForErrors<T>(RecordingLogger<T> logger, int expected)
    {
        var waited = Stopwatch.StartNew();
        while (logger.Errors < expected && waited.Elapsed < TimeSpan.FromSeconds(10))
            await Task.Delay(10, TestContext.Current.CancellationToken);
    }

    // StartAsync returns before the timer exists, so an early advance is lost: a load proves it exists, a quiet
    // pause drains a held tick, and capped advances keep the ring's clock short of a rotation.
    private static async Task ArmTheLoop(FakeTimeProvider time, TimeSpan period, FakeStore store)
    {
        const int MaxAdvances = 100;

        var loadsAtStart = store.Loads;
        for (var advances = 0; store.Loads == loadsAtStart && advances < MaxAdvances; advances++)
        {
            time.Advance(period);
            await Task.Delay(50, TestContext.Current.CancellationToken);
        }

        Assert.True(store.Loads > loadsAtStart, "The refresh loop never loaded, so its timer was never armed.");

        int seen;
        do
        {
            seen = store.Loads;
            await Task.Delay(200, TestContext.Current.CancellationToken);
        }
        while (store.Loads != seen);
    }

    private sealed class RecordingLogger<T> : ILogger<T>
    {
        private readonly List<(LogLevel Level, string Message)> _entries = [];

        // Copied under the lock the loop's thread writes under.
        public IReadOnlyList<(LogLevel Level, string Message)> Snapshot
        {
            get
            {
                lock (_entries)
                    return [.. _entries];
            }
        }

        public int Errors => Snapshot.Count(entry => entry.Level == LogLevel.Error);

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter)
        {
            lock (_entries)
                _entries.Add((logLevel, formatter(state, exception)));
        }
    }
}
