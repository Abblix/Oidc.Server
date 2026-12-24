// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Features.Storages;
using Abblix.Oidc.Server.Features.Tokens.Revocation;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Google.Protobuf;
using Google.Protobuf.WellKnownTypes;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Moq;
using Xunit;
using StoredCutoff = Abblix.Oidc.Server.Features.Storages.Proto.RevocationCutoff;

namespace Abblix.Oidc.Server.UnitTests.Features.Storages;

public class RevocationCutoffRegistryTests
{
    private const string Principal = "subject";

    private static readonly DateTimeOffset Earlier = new(2026, 10, 21, 9, 0, 0, TimeSpan.Zero);
    private static readonly DateTimeOffset Later = Earlier.AddHours(3);
    private static readonly DateTimeOffset ExpiresAt = Later.AddDays(30);

    private readonly FakeTimeProvider _time = new(Earlier);
    private readonly IEntityStorageKeyFactory _keys = new EntityStorageKeyFactory();
    private readonly IDistributedCache _cache;
    private readonly IEntityStorage _storage;

    public RevocationCutoffRegistryTests()
    {
        _cache = new MemoryDistributedCache(
            Options.Create(new MemoryDistributedCacheOptions { Clock = new StoreClock(_time) }));
        _storage = new DistributedCacheStorage(_cache, new ProtobufSerializer());
    }

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private string Key => _keys.RevocationCutoffKey(SingleIssuer.Tenant, RevocationScope.Subject, Principal);

    private RevocationCutoffRegistry Registry(IEntityStorage? storage = null) => new(storage ?? _storage, _keys);

    private Task<DateTimeOffset?> CutoffAsync() => Registry().GetCutoffAsync(SingleIssuer.Tenant, RevocationScope.Subject, Principal, Ct);

    [Fact]
    public async Task A_first_cutoff_is_recorded()
    {
        await Registry().SetCutoffAsync(SingleIssuer.Tenant, RevocationScope.Subject, Principal, Earlier, ExpiresAt, Ct);

        Assert.Equal(Earlier, await CutoffAsync());
    }

    [Fact]
    public async Task A_later_cutoff_replaces_an_earlier_one()
    {
        await Registry().SetCutoffAsync(SingleIssuer.Tenant, RevocationScope.Subject, Principal, Earlier, ExpiresAt, Ct);
        await Registry().SetCutoffAsync(SingleIssuer.Tenant, RevocationScope.Subject, Principal, Later, ExpiresAt, Ct);

        Assert.Equal(Later, await CutoffAsync());
    }

    [Fact]
    public async Task An_earlier_cutoff_arriving_later_changes_nothing()
    {
        await Registry().SetCutoffAsync(SingleIssuer.Tenant, RevocationScope.Subject, Principal, Later, ExpiresAt, Ct);
        await Registry().SetCutoffAsync(SingleIssuer.Tenant, RevocationScope.Subject, Principal, Earlier, ExpiresAt, Ct);

        Assert.Equal(Later, await CutoffAsync());
    }

    [Fact]
    public async Task An_earlier_cutoff_racing_a_later_one_into_an_empty_record_leaves_the_later()
    {
        var racing = new LetsAnotherCallerIn(_storage, Key);
        racing.OnNextReadOf(() => Registry().SetCutoffAsync(SingleIssuer.Tenant, RevocationScope.Subject, Principal, Later, ExpiresAt, Ct));

        await Registry(racing.Storage).SetCutoffAsync(SingleIssuer.Tenant, RevocationScope.Subject, Principal, Earlier, ExpiresAt, Ct);

        Assert.Equal(Later, await CutoffAsync());
    }

    [Fact]
    public async Task An_earlier_cutoff_racing_a_later_one_over_an_older_record_leaves_the_later()
    {
        await Registry().SetCutoffAsync(SingleIssuer.Tenant, RevocationScope.Subject, Principal, Earlier.AddHours(-1), ExpiresAt, Ct);
        var racing = new LetsAnotherCallerIn(_storage, Key);
        racing.OnNextReadOf(() => Registry().SetCutoffAsync(SingleIssuer.Tenant, RevocationScope.Subject, Principal, Later, ExpiresAt, Ct));

        await Registry(racing.Storage).SetCutoffAsync(SingleIssuer.Tenant, RevocationScope.Subject, Principal, Earlier, ExpiresAt, Ct);

        Assert.Equal(Later, await CutoffAsync());
    }

    [Fact]
    public async Task A_later_cutoff_racing_an_earlier_one_is_recorded()
    {
        await Registry().SetCutoffAsync(SingleIssuer.Tenant, RevocationScope.Subject, Principal, Earlier.AddHours(-1), ExpiresAt, Ct);
        var racing = new LetsAnotherCallerIn(_storage, Key);
        racing.OnNextReadOf(() => Registry().SetCutoffAsync(SingleIssuer.Tenant, RevocationScope.Subject, Principal, Earlier, ExpiresAt, Ct));

        await Registry(racing.Storage).SetCutoffAsync(SingleIssuer.Tenant, RevocationScope.Subject, Principal, Later, ExpiresAt, Ct);

        Assert.Equal(Later, await CutoffAsync());
    }

    [Fact]
    public async Task A_repeated_revocation_keeps_the_record_longer_without_moving_the_cutoff()
    {
        var firstExpiry = Later.AddDays(1);
        var repeatedExpiry = Later.AddDays(2);
        await Registry().SetCutoffAsync(SingleIssuer.Tenant, RevocationScope.Subject, Principal, Later, firstExpiry, Ct);
        await Registry().SetCutoffAsync(SingleIssuer.Tenant, RevocationScope.Subject, Principal, Earlier, repeatedExpiry, Ct);

        _time.SetUtcNow(firstExpiry.AddMinutes(1));

        Assert.Equal(Later, await CutoffAsync());
    }

    [Fact]
    public async Task A_shorter_expiry_does_not_shorten_the_record()
    {
        var longExpiry = Later.AddDays(2);
        var shortExpiry = Later.AddDays(1);
        await Registry().SetCutoffAsync(SingleIssuer.Tenant, RevocationScope.Subject, Principal, Earlier, longExpiry, Ct);
        await Registry().SetCutoffAsync(SingleIssuer.Tenant, RevocationScope.Subject, Principal, Later, shortExpiry, Ct);

        _time.SetUtcNow(shortExpiry.AddMinutes(1));

        Assert.Equal(Later, await CutoffAsync());
    }

    [Fact]
    public async Task A_later_cutoff_carries_its_later_expiry()
    {
        var firstExpiry = Later.AddDays(1);
        var laterExpiry = Later.AddDays(2);
        await Registry().SetCutoffAsync(SingleIssuer.Tenant, RevocationScope.Subject, Principal, Earlier, firstExpiry, Ct);
        await Registry().SetCutoffAsync(SingleIssuer.Tenant, RevocationScope.Subject, Principal, Later, laterExpiry, Ct);

        _time.SetUtcNow(firstExpiry.AddMinutes(1));
        Assert.Equal(Later, await CutoffAsync());

        _time.SetUtcNow(laterExpiry.AddMinutes(1));
        Assert.Null(await CutoffAsync());
    }

    [Fact]
    public async Task A_record_in_another_encoding_of_the_same_value_is_replaced()
    {
        await _cache.SetAsync(Key, NonCanonicalCutoff(Earlier), new DistributedCacheEntryOptions(), Ct);

        await Registry().SetCutoffAsync(SingleIssuer.Tenant, RevocationScope.Subject, Principal, Later, ExpiresAt, Ct);

        Assert.Equal(Later, await CutoffAsync());
    }

    [Fact]
    public async Task A_record_holding_no_cutoff_is_given_one()
    {
        await _storage.SetAsync(
            Key,
            new StoredCutoff { ExpiresAt = Timestamp.FromDateTimeOffset(ExpiresAt) },
            new StorageOptions { AbsoluteExpiration = ExpiresAt },
            Ct);

        await Registry().SetCutoffAsync(SingleIssuer.Tenant, RevocationScope.Subject, Principal, Earlier, ExpiresAt, Ct);

        Assert.Equal(Earlier, await CutoffAsync());
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    public async Task A_repeated_revocation_keeps_a_record_without_an_expiry_as_long_as_it_asks(int hoursEarlier)
    {
        var retention = TimeSpan.FromDays(30);
        await _storage.SetAsync(
            Key,
            new StoredCutoff { Cutoff = Timestamp.FromDateTimeOffset(Earlier) },
            new StorageOptions { AbsoluteExpiration = Earlier + retention },
            Ct);

        var repeatedExpiry = Earlier.AddDays(10) + retention;
        _time.SetUtcNow(Earlier.AddDays(10));
        await Registry().SetCutoffAsync(
            SingleIssuer.Tenant, RevocationScope.Subject, Principal, Earlier.AddHours(-hoursEarlier), repeatedExpiry, Ct);

        _time.SetUtcNow(repeatedExpiry.AddMinutes(-1));

        Assert.Equal(Earlier, await CutoffAsync());
    }

    [Fact]
    public async Task A_record_without_an_expiry_holding_a_future_cutoff_outlives_an_earlier_revocation()
    {
        var future = Earlier.AddDays(40);
        var ownExpiry = future.AddDays(31);
        await _storage.SetAsync(
            Key,
            new StoredCutoff { Cutoff = Timestamp.FromDateTimeOffset(future) },
            new StorageOptions { AbsoluteExpiration = ownExpiry },
            Ct);

        var shorterExpiry = Earlier.AddDays(31);
        await Registry().SetCutoffAsync(SingleIssuer.Tenant, RevocationScope.Subject, Principal, Earlier, shorterExpiry, Ct);

        _time.SetUtcNow(ownExpiry.AddMinutes(-1));

        Assert.Equal(future, await CutoffAsync());
    }

    [Fact]
    public async Task A_storage_never_reporting_a_replace_fails_the_revocation()
    {
        var storage = new Mock<IEntityStorage>(MockBehavior.Strict);
        storage
            .Setup(s => s.GetAsync<StoredCutoff>(Key, false, It.IsAny<CancellationToken?>()))
            .ReturnsAsync(new StoredCutoff { Cutoff = Timestamp.FromDateTimeOffset(Earlier) });
        storage
            .Setup(s => s.TryReplaceAsync(
                Key,
                It.IsAny<StoredCutoff>(),
                It.IsAny<StoredCutoff>(),
                It.IsAny<StorageOptions>(),
                It.IsAny<CancellationToken?>()))
            .ReturnsAsync(false);

        await Assert.ThrowsAsync<InvalidOperationException>(
            () => Registry(storage.Object).SetCutoffAsync(SingleIssuer.Tenant, RevocationScope.Subject, Principal, Later, ExpiresAt, Ct));
    }

    // A protobuf writer never writes zero nanoseconds out; a reader takes them as the same instant.
    private static byte[] NonCanonicalCutoff(DateTimeOffset cutoff)
    {
        using var timestamp = new MemoryStream();
        var inner = new CodedOutputStream(timestamp);
        inner.WriteTag(1, WireFormat.WireType.Varint);
        inner.WriteInt64(cutoff.ToUnixTimeSeconds());
        inner.WriteTag(2, WireFormat.WireType.Varint);
        inner.WriteInt32(0);
        inner.Flush();

        using var record = new MemoryStream();
        var outer = new CodedOutputStream(record);
        outer.WriteTag(1, WireFormat.WireType.LengthDelimited);
        outer.WriteBytes(ByteString.CopyFrom(timestamp.ToArray()));
        outer.Flush();

        return record.ToArray();
    }
}
