// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using Abblix.Jwt.ExternalKeys;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Xunit;

namespace Abblix.Jwt.UnitTests;

public sealed partial class KeyRingTests
{
    // The adopted keys are judged before any partition opens, so a refusal leaves nothing minted.
    [Fact]
    public async Task AnOpening_WithKeysAdoptedWhereNoPartitionTakesThem_IsRefusedBeforeAnyKeyIsMinted()
    {
        var adopted = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature);
        var (rings, store) = RingsKeeping(
            Keeping(), StubCustodian(_keyEncryptionKey), Adopted(KeyRingOptions.DefaultPartition, [adopted]));

        await Assert.ThrowsAsync<InvalidOperationException>(() => Open(rings, "acme"));

        Assert.Empty(store.Entries);
    }

    [Fact]
    public async Task AHostWithFixedPartitions_RefusesToStart_WithKeysAdoptedIntoAPartitionItNeverKeeps()
    {
        var ct = TestContext.Current.CancellationToken;
        var store = new FakeStore();
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddJsonWebTokens();
        services.AddSingleton(StubCustodian(_keyEncryptionKey));
        services.AddSingleton<IKeyRingStore>(store);
        services.AddSingleton<TimeProvider>(new FakeTimeProvider(Now));
        services.ComposeExternalKeyBackends();
        services.Configure<KeyRingOptions>(options => options.Partitions = ["acme"]);
        services.AddKeyRing(new MintedKeys
        {
            KeyEncryptionKeyName = KeyEncryptionKeyName,
            AdoptedKeys = Adopted("initech", [JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature)]),
        });
        var provider = services.BuildServiceProvider();
        _providers.Add(provider);

        var hosted = provider.GetServices<IHostedService>().ToArray();
        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
        {
            foreach (var starting in hosted.OfType<IHostedLifecycleService>())
                await starting.StartingAsync(ct);

            foreach (var service in hosted)
                await service.StartAsync(ct);
        });

        Assert.Empty(store.Entries);
    }

    [Fact]
    public async Task ARefreshBeforeTheStart_WithKeysAdoptedIntoAPartitionTheRingNeverKeeps_IsRefusedBeforeAnyKeyIsMinted()
    {
        var ct = TestContext.Current.CancellationToken;
        var store = new FakeStore();
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddJsonWebTokens();
        services.AddSingleton(StubCustodian(_keyEncryptionKey));
        services.AddSingleton<IKeyRingStore>(store);
        services.AddSingleton<TimeProvider>(new FakeTimeProvider(Now));
        services.ComposeExternalKeyBackends();
        services.Configure<KeyRingOptions>(options => options.Partitions = ["acme"]);
        services.AddKeyRing(new MintedKeys
        {
            KeyEncryptionKeyName = KeyEncryptionKeyName,
            AdoptedKeys = Adopted("initech", [JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature)]),
        });
        var provider = services.BuildServiceProvider();
        _providers.Add(provider);

        var ring = provider.GetRequiredService<IKeyRings>().For("acme");

        await Assert.ThrowsAsync<InvalidOperationException>(() => ring.RefreshAsync(ct));
        Assert.Empty(store.Entries);
    }

    // Partitions that come and go never include the unnamed one, while a named one may still appear.
    [Fact]
    public void KeysAdoptedIntoTheUnnamedPartition_WhenThePartitionsComeAndGo_RefuseTheStart()
    {
        var adopted = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature);

        var (minting, _) = RingsKeeping(Keeping(), StubCustodian(_keyEncryptionKey));
        minting.CheckAdoption();

        var (named, _) = RingsKeeping(Keeping(), StubCustodian(_keyEncryptionKey), Adopted("acme", [adopted]));
        named.CheckAdoption();

        var (unnamed, _) = RingsKeeping(
            Keeping(), StubCustodian(_keyEncryptionKey), Adopted(KeyRingOptions.DefaultPartition, [adopted]));
        Assert.Throws<InvalidOperationException>(unnamed.CheckAdoption);
    }

    [Theory]
    [InlineData("initech")]
    [InlineData(KeyRingOptions.DefaultPartition)]
    public void KeysAdoptedIntoAPartitionTheSettingsDoNotKeep_RefuseTheStart(string partition)
    {
        var adopted = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature);

        var (kept, _, _) = CreateRings(
            TimeSpan.FromHours(1), new FakeTimeProvider(Now), Adopted("acme", [adopted]), "acme", "globex");
        kept.CheckAdoption();

        var (unkept, _, _) = CreateRings(
            TimeSpan.FromHours(1), new FakeTimeProvider(Now), Adopted(partition, [adopted]), "acme", "globex");
        Assert.Throws<InvalidOperationException>(unkept.CheckAdoption);
    }

    [Theory]
    [InlineData("globex", false, true)]
    [InlineData("globex", true, true)]
    [InlineData("globex", false, false)]
    public void OneKeyAdoptedIntoTwoPartitions_RefusesTheStart_NamingBoth(
        string other,
        bool otherKeyId,
        bool partitionsFixed)
    {
        var adopted = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature);
        var copy = otherKeyId ? adopted with { KeyId = "another" } : adopted;
        var adoptedKeys = new Dictionary<string, IReadOnlyList<JsonWebKey>>
        {
            ["acme"] = [adopted],
            [other] = [copy],
        };

        var parts = partitionsFixed
            ? CreateRings(TimeSpan.FromHours(1), new FakeTimeProvider(Now), adoptedKeys, "acme", other).Item1
            : RingsKeeping(Keeping(), StubCustodian(_keyEncryptionKey), adoptedKeys).Item1;

        var refusal = Assert.Throws<InvalidOperationException>(parts.CheckAdoption);
        Assert.Contains("'acme'", refusal.Message, StringComparison.Ordinal);
        Assert.Contains($"'{other}'", refusal.Message, StringComparison.Ordinal);
    }

    // The unkept partition is the refusal reported, since removing it fixes the sharing too.
    [Fact]
    public void OneKeyAdoptedIntoAKeptAndAnUnkeptPartition_IsRefusedForTheUnkeptOne()
    {
        var adopted = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature);
        var adoptedKeys = new Dictionary<string, IReadOnlyList<JsonWebKey>>
        {
            ["acme"] = [adopted],
            ["initech"] = [adopted],
        };

        var (parts, _, _) = CreateRings(TimeSpan.FromHours(1), new FakeTimeProvider(Now), adoptedKeys, "acme");

        var refusal = Assert.Throws<InvalidOperationException>(parts.CheckAdoption);
        Assert.Contains("'initech'", refusal.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("'acme'", refusal.Message, StringComparison.Ordinal);
    }

    // The unnamed partition is the refusal reported, since removing it fixes the sharing too.
    [Fact]
    public void OneKeyAdoptedIntoTheUnnamedAndANamedPartition_IsRefusedForTheUnnamedOne()
    {
        var adopted = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature);
        var adoptedKeys = new Dictionary<string, IReadOnlyList<JsonWebKey>>
        {
            [KeyRingOptions.DefaultPartition] = [adopted],
            ["acme"] = [adopted],
        };

        var (parts, _) = RingsKeeping(Keeping(), StubCustodian(_keyEncryptionKey), adoptedKeys);

        var refusal = Assert.Throws<InvalidOperationException>(parts.CheckAdoption);
        Assert.DoesNotContain("'acme'", refusal.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void OneKeyAdoptedTwiceIntoOnePartition_Starts()
    {
        var adopted = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature);

        var (parts, _, _) = CreateRings(
            TimeSpan.FromHours(1), new FakeTimeProvider(Now), Adopted("acme", [adopted, adopted]), "acme", "globex");

        parts.CheckAdoption();
    }
}
