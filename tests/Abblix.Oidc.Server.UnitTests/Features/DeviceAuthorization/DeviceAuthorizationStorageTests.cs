// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Utils;
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Threading;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common.Implementation;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Features.DeviceAuthorization;
using Abblix.Oidc.Server.Features.Storages;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.DeviceAuthorization;

public class DeviceAuthorizationStorageTests
{
    private const string DeviceCode = "device_code_abc123";
    private const string UserCode = "12345678";
    private const string RequestKey = "device:request:device_code_abc123";
    private const string UserCodeKey = "device:user-code:12345678";

    private readonly DateTimeOffset _now = new(2024, 1, 1, 12, 0, 0, TimeSpan.Zero);
    private readonly Mock<IDistributedCache> _cache = new(MockBehavior.Loose);
    private readonly Mock<IBinarySerializer> _serializer = new(MockBehavior.Loose);
    private readonly DeviceAuthorizationStorage _storage;

    public DeviceAuthorizationStorageTests()
    {
        var keyFactory = new Mock<IEntityStorageKeyFactory>(MockBehavior.Loose);
        keyFactory.Setup(f => f.DeviceAuthorizationRequestKey(TestTenant.Matched, DeviceCode)).Returns(RequestKey);
        keyFactory.Setup(f => f.DeviceAuthorizationUserCodeKey(TestTenant.Matched, UserCode)).Returns(UserCodeKey);

        _serializer.Setup(s => s.Serialize(It.IsAny<DeviceAuthorizationRequest>())).Returns([1, 2, 3]);
        _serializer.Setup(s => s.Serialize(It.IsAny<string>())).Returns([4, 5, 6]);

        // The claim reads the record it removes, so a mock answering nothing would look like another caller took it.
        _serializer
            .Setup(s => s.Deserialize<DeviceAuthorizationRequest>(It.IsAny<byte[]>()))
            .Returns(() => NewRequest(_now.AddMinutes(10)));
        _serializer.Setup(s => s.Deserialize<string>(It.IsAny<byte[]>())).Returns(DeviceCode);

        _storage = new DeviceAuthorizationStorage(
            new RecordingLoggerFactory().CreateLogger<DeviceAuthorizationStorage>(),
            TestFingerprints.Instance,
            new DistributedCacheStorage(_cache.Object, _serializer.Object),
            keyFactory.Object,
            new FakeTimeProvider(_now));
    }

    private static DeviceAuthorizationRequest NewRequest(DateTimeOffset expiresAt) =>
        new("client", [Scopes.OpenId], null, UserCode)
        {
            Status = DeviceAuthorizationStatus.Pending,
            ExpiresAt = expiresAt,
        };

    [Fact]
    public async Task StoreAsync_SeedsExpiresAt_FromNowPlusLifetime()
    {
        var request = new DeviceAuthorizationRequest("client", [Scopes.OpenId], null, UserCode);

        await _storage.StoreAsync(SingleIssuer.Tenant, DeviceCode, request, TimeSpan.FromMinutes(15));

        Assert.Equal(_now + TimeSpan.FromMinutes(15), request.ExpiresAt);
    }

    [Fact]
    public async Task UpdateAsync_AppliesProvidedRemainingLifetime_AsCacheTtl()
    {
        // The caller (token endpoint) supplies the remaining lifetime; the storage applies it verbatim so that
        // repeated polling caps the TTL at what is left, never the full code lifetime.
        var request = NewRequest(_now + TimeSpan.FromMinutes(3));
        DistributedCacheEntryOptions? captured = null;
        _cache
            .Setup(c => c.SetAsync(
                RequestKey,
                It.IsAny<byte[]>(),
                It.IsAny<DistributedCacheEntryOptions>(),
                It.IsAny<CancellationToken>()))
            .Callback<string, byte[], DistributedCacheEntryOptions, CancellationToken>(
                (_, _, opts, _) => captured = opts)
            .Returns(Task.CompletedTask);

        var reference = new DeviceAuthorizationReference(RequestKey) { Space = TenantKey.SpaceOf(SingleIssuer.Tenant) };
        await _storage.UpdateAsync(SingleIssuer.Tenant, reference, request, TimeSpan.FromMinutes(3));

        Assert.NotNull(captured);
        Assert.Equal(TimeSpan.FromMinutes(3), captured.AbsoluteExpirationRelativeToNow);
    }

    // A real cache, not a mock: the take-once claim is several store calls that a mock answering true would skip.
    [Fact]
    public async Task TryRemoveAsync_WhenTheIndexCleanupFails_StillTellsTheCallerItTookTheCode()
    {
        var failing = new FailOnRemove(RealCache(), UserCodeKey);
        var log = new RecordingLoggerFactory();
        var storage = StorageOver(failing, log);

        await failing.SetAsync(RequestKey, [1, 2, 3], new(), TestContext.Current.CancellationToken);

        Assert.True(await storage.TryRemoveAsync(SingleIssuer.Tenant, DeviceCode, UserCode));

        Assert.Null(await failing.GetAsync(RequestKey, TestContext.Current.CancellationToken));
        Assert.Equal(1, failing.Attempts);

        // The log is the only trace of the dangling index; an operator filters on the event id, so it is asserted too.
        var entry = Assert.Single(log.Entries);
        Assert.Equal(LogLevel.Warning, entry.Level);
        Assert.Equal(
            LogEvents.Device.DeviceAuthorizationStorage.UserCodeIndexNotRemovedAfterClaim, entry.EventId.Id);

        // The message names the device code only by fingerprint and the user code not at all: the method never reads
        // the record, so the user code it was handed may be a live one of another request.
        Assert.Contains(TestFingerprints.Instance.Of(DeviceCode).ToString(), entry.Message);
        Assert.DoesNotContain(DeviceCode, entry.Message);
        Assert.DoesNotContain(UserCodeKey, entry.Message);
        Assert.DoesNotContain(UserCode, entry.Message);

        // The store's fault travels on the exception, which a sink renders too and which does name the key:
        // the absence asserted above bounds only the method's own message.
        Assert.NotNull(entry.Exception);
        Assert.Contains(UserCodeKey, entry.Exception.Message);
    }

    [Fact]
    public async Task TryRemoveAsync_RemovesTheIndex_AndTellsTheCallerItTookTheCode()
    {
        var cache = RealCache();
        var storage = StorageOver(cache);

        await cache.SetAsync(RequestKey, [1, 2, 3], new(), TestContext.Current.CancellationToken);
        await cache.SetAsync(UserCodeKey, [4, 5, 6], new(), TestContext.Current.CancellationToken);

        Assert.True(await storage.TryRemoveAsync(SingleIssuer.Tenant, DeviceCode, UserCode));

        Assert.Null(await cache.GetAsync(RequestKey, TestContext.Current.CancellationToken));
        Assert.Null(await cache.GetAsync(UserCodeKey, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task TryRemoveAsync_WhenTheCodeIsGone_LeavesTheIndexAlone()
    {
        var cache = RealCache();
        var storage = StorageOver(cache);

        await cache.SetAsync(UserCodeKey, [4, 5, 6], new(), TestContext.Current.CancellationToken);

        Assert.False(await storage.TryRemoveAsync(SingleIssuer.Tenant, DeviceCode, UserCode));

        Assert.NotNull(await cache.GetAsync(UserCodeKey, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task RemoveAsync_WhenTheIndexCleanupFails_StillRemovesTheRequest()
    {
        var failing = new FailOnRemove(RealCache(), UserCodeKey);
        var log = new RecordingLoggerFactory();
        var storage = StorageOver(failing, log);

        _serializer
            .Setup(s => s.Deserialize<DeviceAuthorizationRequest>(It.IsAny<byte[]>()))
            .Returns(NewRequest(_now.AddMinutes(5)));

        await failing.SetAsync(RequestKey, [1, 2, 3], new(), TestContext.Current.CancellationToken);

        await storage.RemoveAsync(SingleIssuer.Tenant, DeviceCode);

        Assert.Null(await failing.GetAsync(RequestKey, TestContext.Current.CancellationToken));
        Assert.Equal(1, failing.Attempts);
        Assert.Single(log.Entries);
    }

    [Fact]
    public async Task RemoveAsync_WhenTheIndexCleanupFails_ReportsUnderTheDiscardEvent()
    {
        var failing = new FailOnRemove(RealCache(), UserCodeKey);
        var log = new RecordingLoggerFactory();
        var storage = StorageOver(failing, log);

        _serializer
            .Setup(s => s.Deserialize<DeviceAuthorizationRequest>(It.IsAny<byte[]>()))
            .Returns(NewRequest(_now.AddMinutes(5)));

        await failing.SetAsync(RequestKey, [1, 2, 3], new(), TestContext.Current.CancellationToken);

        await storage.RemoveAsync(SingleIssuer.Tenant, DeviceCode);

        var entry = Assert.Single(log.Entries);
        Assert.Equal(LogLevel.Warning, entry.Level);
        Assert.Equal(
            LogEvents.Device.DeviceAuthorizationStorage.UserCodeIndexNotRemovedBeforeDiscard,
            entry.EventId.Id);
        Assert.Contains(TestFingerprints.Instance.Of(UserCode).ToString(), entry.Message);
        Assert.DoesNotContain(UserCode, entry.Message);

        Assert.Null(await failing.GetAsync(RequestKey, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task RemoveAsync_WhenThePrimaryRemovalFails_Raises()
    {
        var failing = new FailOnRemove(RealCache(), RequestKey);
        var storage = StorageOver(failing);

        await failing.SetAsync(RequestKey, [1, 2, 3], new(), TestContext.Current.CancellationToken);

        await Assert.ThrowsAsync<InvalidOperationException>(() => storage.RemoveAsync(SingleIssuer.Tenant, DeviceCode));
    }

    // A real cache and serializer: the index and the record meet in the stored bytes, which stubs do not exercise.
    [Fact]
    public async Task AStoredRequest_IsFoundByEitherCode_UntilItIsClaimed()
    {
        var entities = new DistributedCacheStorage(RealCache(), new ProtobufSerializer());
        var storage = StorageOver(entities);
        var request = NewRequest(_now.AddMinutes(10));

        await storage.StoreAsync(SingleIssuer.Tenant, DeviceCode, request, TimeSpan.FromMinutes(10));

        Assert.NotNull(await storage.TryGetByDeviceCodeAsync(SingleIssuer.Tenant, DeviceCode));

        var found = await storage.TryGetByUserCodeAsync(SingleIssuer.Tenant, UserCode);
        Assert.NotNull(found);
        Assert.Equal(RequestKey, found.Value.Reference.Key);
        Assert.Equal(UserCode, found.Value.Request.UserCode);

        // Twice, because the lookup must not consume what it finds: the verification service makes this
        // call to show the confirmation page and again to act on the answer, with the same user code.
        Assert.NotNull(await storage.TryGetByUserCodeAsync(SingleIssuer.Tenant, UserCode));

        Assert.True(await storage.TryRemoveAsync(SingleIssuer.Tenant, DeviceCode, UserCode));

        Assert.Null(await storage.TryGetByDeviceCodeAsync(SingleIssuer.Tenant, DeviceCode));

        // Read from the store: a lookup by user code follows the index to the record, so once the record is gone
        // it would report a dangling entry as removed.
        Assert.Null(await entities.GetAsync<string>(UserCodeKey, removeOnRetrieval: false));
    }

    // The device code alone redeems the tokens once the user approves, so no stored value may carry it.
    [Fact]
    public async Task NoStoredValue_CarriesTheDeviceCode()
    {
        var cache = new RecordingCache(RealCache());

        // The real key factory: the index stores a key as its value, and the stand-in's keys hold the device code.
        var storage = new DeviceAuthorizationStorage(
            new RecordingLoggerFactory().CreateLogger<DeviceAuthorizationStorage>(),
            TestFingerprints.Instance,
            new DistributedCacheStorage(cache, new ProtobufSerializer()),
            new EntityStorageKeyFactory(),
            new FakeTimeProvider(_now));

        await storage.StoreAsync(SingleIssuer.Tenant, DeviceCode, NewRequest(_now.AddMinutes(10)), TimeSpan.FromMinutes(10));

        var deviceCode = System.Text.Encoding.UTF8.GetBytes(DeviceCode);
        Assert.NotEmpty(cache.Written);
        Assert.All(cache.Written, value => Assert.Equal(-1, value.AsSpan().IndexOf(deviceCode)));
    }

    [Fact]
    public async Task AReferenceOfOneTenant_ReadsAndWritesNothingAtAnother()
    {
        var acme = Tenant("acme");
        var globex = Tenant("globex");
        var storage = RealStorage(new EntityStorageKeyFactory());
        await storage.StoreAsync(acme, DeviceCode, NewRequest(_now.AddMinutes(10)), TimeSpan.FromMinutes(10));
        var (reference, request) = (await storage.TryGetByUserCodeAsync(acme, UserCode))!.Value;

        Assert.Null(await storage.TryGetAsync(globex, reference));

        await storage.UpdateAsync(
            globex,
            reference,
            request with { Status = DeviceAuthorizationStatus.Denied },
            TimeSpan.FromMinutes(5));
        Assert.Equal(request.Status, (await storage.TryGetAsync(acme, reference))!.Status);
    }

    // An id that begins or is cased alike, and the same id created again (another generation), are other tenants.
    [Theory]
    [InlineData("acme", "", "acme2", "")]
    [InlineData("acme", "", "acme-eu", "")]
    [InlineData("acme", "", "acme", "2")]
    [InlineData("acme2", "", "acme", "")]
    [InlineData("Acme", "", "acme", "")]
    public async Task AReferenceOfOneTenant_ReadsAndWritesNothingAtATenantNamedAlike(
        string readerId, string readerGeneration, string ownerId, string ownerGeneration)
    {
        var reader = Tenant(readerId, readerGeneration);
        var owner = Tenant(ownerId, ownerGeneration);
        var storage = RealStorage(new EntityStorageKeyFactory());
        await storage.StoreAsync(owner, DeviceCode, NewRequest(_now.AddMinutes(10)), TimeSpan.FromMinutes(10));
        var (reference, request) = (await storage.TryGetByUserCodeAsync(owner, UserCode))!.Value;

        Assert.Null(await storage.TryGetAsync(reader, reference));

        await storage.UpdateAsync(
            reader,
            reference,
            request with { Status = DeviceAuthorizationStatus.Denied },
            TimeSpan.FromMinutes(5));
        Assert.Equal(DeviceAuthorizationStatus.Pending, (await storage.TryGetAsync(owner, reference))!.Status);
    }

    [Theory]
    [InlineData("host:{0}:{1}")]
    [InlineData("host:tenant:{0}:{1}")]
    [InlineData("{0}:{1}")]
    public async Task UnderAHostsOwnKeys_TheDeviceFlowFindsAndDecidesItsRecord(string keyShape)
    {
        var acme = Tenant("acme");
        var keys = new Mock<IEntityStorageKeyFactory>(MockBehavior.Strict);
        keys.Setup(f => f.DeviceAuthorizationRequestKey(It.IsAny<TenantDefinition>(), It.IsAny<string>()))
            .Returns<TenantDefinition, string>((tenant, code) => HostKey(keyShape, tenant, "device:request:" + code));
        keys.Setup(f => f.DeviceAuthorizationUserCodeKey(It.IsAny<TenantDefinition>(), It.IsAny<string>()))
            .Returns<TenantDefinition, string>((tenant, code) => HostKey(keyShape, tenant, "device:user-code:" + code));
        var storage = RealStorage(keys.Object);
        await storage.StoreAsync(acme, DeviceCode, NewRequest(_now.AddMinutes(10)), TimeSpan.FromMinutes(10));

        Assert.NotNull(await storage.TryGetByDeviceCodeAsync(acme, DeviceCode));
        var (reference, request) = (await storage.TryGetByUserCodeAsync(acme, UserCode))!.Value;

        await storage.UpdateAsync(
            acme,
            reference,
            request with { Status = DeviceAuthorizationStatus.Denied },
            TimeSpan.FromMinutes(5));
        Assert.Equal(DeviceAuthorizationStatus.Denied, (await storage.TryGetByDeviceCodeAsync(acme, DeviceCode))!.Status);
    }

    [Fact]
    public async Task AReferenceBuiltFromAKeyAlone_ReadsAndWritesNothing()
    {
        var acme = Tenant("acme");
        var storage = RealStorage(new EntityStorageKeyFactory());
        await storage.StoreAsync(acme, DeviceCode, NewRequest(_now.AddMinutes(10)), TimeSpan.FromMinutes(10));
        var (found, request) = (await storage.TryGetByUserCodeAsync(acme, UserCode))!.Value;
        var built = new DeviceAuthorizationReference(found.Key);

        Assert.Null(await storage.TryGetAsync(acme, built));

        await storage.UpdateAsync(
            acme,
            built,
            request with { Status = DeviceAuthorizationStatus.Denied },
            TimeSpan.FromMinutes(5));
        Assert.Equal(DeviceAuthorizationStatus.Pending, (await storage.TryGetAsync(acme, found))!.Status);
    }

    [Fact]
    public async Task UnderAHostsOwnKeys_ATenantTheServerCannotName_LeavesNothingStored()
    {
        var unnamed = Tenant("a:b");
        var keys = new Mock<IEntityStorageKeyFactory>(MockBehavior.Strict);
        keys.Setup(f => f.DeviceAuthorizationRequestKey(It.IsAny<TenantDefinition>(), It.IsAny<string>()))
            .Returns<TenantDefinition, string>((tenant, code) => HostKey("host:{0}:{1}", tenant, "device:request:" + code));
        keys.Setup(f => f.DeviceAuthorizationUserCodeKey(It.IsAny<TenantDefinition>(), It.IsAny<string>()))
            .Returns<TenantDefinition, string>((tenant, code) => HostKey("host:{0}:{1}", tenant, "device:user-code:" + code));
        var entities = new DistributedCacheStorage(RealCache(), new ProtobufSerializer());
        var storage = RealStorage(keys.Object, entities);

        await Assert.ThrowsAsync<InvalidOperationException>(
            () => storage.StoreAsync(unnamed, DeviceCode, NewRequest(_now.AddMinutes(10)), TimeSpan.FromMinutes(10)));

        Assert.Null(await entities.GetAsync<DeviceAuthorizationRequest>(
            HostKey("host:{0}:{1}", unnamed, "device:request:" + DeviceCode), removeOnRetrieval: false));
        Assert.Null(await entities.GetAsync<string>(
            HostKey("host:{0}:{1}", unnamed, "device:user-code:" + UserCode), removeOnRetrieval: false));
    }

    private static string HostKey(string shape, TenantDefinition tenant, string key)
        => string.Format(CultureInfo.InvariantCulture, shape, tenant.Id, key);

    private static TenantDefinition Tenant(string id, string generation = "")
        => new() { Id = id, Issuer = new Uri("https://auth.example.com/" + id), Generation = generation };

    private DeviceAuthorizationStorage RealStorage(IEntityStorageKeyFactory keys, IEntityStorage? entities = null)
        => new(
            new RecordingLoggerFactory().CreateLogger<DeviceAuthorizationStorage>(),
            TestFingerprints.Instance,
            entities ?? new DistributedCacheStorage(RealCache(), new ProtobufSerializer()),
            keys,
            new FakeTimeProvider(_now));

    private static IDistributedCache RealCache()
        => new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));

    private DeviceAuthorizationStorage StorageOver(
        IDistributedCache cache, RecordingLoggerFactory? log = null)
        => StorageOver(new DistributedCacheStorage(cache, _serializer.Object), log);

    private DeviceAuthorizationStorage StorageOver(
        IEntityStorage entities, RecordingLoggerFactory? log = null)
    {
        var keyFactory = new Mock<IEntityStorageKeyFactory>(MockBehavior.Loose);
        keyFactory.Setup(f => f.DeviceAuthorizationRequestKey(TestTenant.Matched, DeviceCode)).Returns(RequestKey);
        keyFactory.Setup(f => f.DeviceAuthorizationUserCodeKey(TestTenant.Matched, UserCode)).Returns(UserCodeKey);

        return new DeviceAuthorizationStorage(
            (log ?? new RecordingLoggerFactory()).CreateLogger<DeviceAuthorizationStorage>(),
            TestFingerprints.Instance,
            entities,
            keyFactory.Object,
            new FakeTimeProvider(_now));
    }

    private sealed class RecordingCache(IDistributedCache inner) : IDistributedCache
    {
        public List<byte[]> Written { get; } = [];

        public Task SetAsync(
            string key, byte[] value, DistributedCacheEntryOptions options, CancellationToken token = default)
        {
            Written.Add(value);
            return inner.SetAsync(key, value, options, token);
        }

        public void Set(string key, byte[] value, DistributedCacheEntryOptions options)
        {
            Written.Add(value);
            inner.Set(key, value, options);
        }

        public Task<byte[]?> GetAsync(string key, CancellationToken token = default) => inner.GetAsync(key, token);

        public byte[]? Get(string key) => inner.Get(key);

        public Task RefreshAsync(string key, CancellationToken token = default) => inner.RefreshAsync(key, token);

        public void Refresh(string key) => inner.Refresh(key);

        public Task RemoveAsync(string key, CancellationToken token = default) => inner.RemoveAsync(key, token);

        public void Remove(string key) => inner.Remove(key);
    }

    private sealed class FailOnRemove(IDistributedCache inner, string failingKey) : IDistributedCache
    {
        public int Attempts { get; private set; }

        public Task RemoveAsync(string key, CancellationToken token = default)
        {
            if (key != failingKey)
                return inner.RemoveAsync(key, token);

            Attempts++;

            // StackExchange.Redis names the key in its fault. Without it, every assertion about what a log record
            // does not contain would pass by construction.
            throw new InvalidOperationException($"the store is unavailable: DEL {key}");
        }

        public Task<byte[]?> GetAsync(string key, CancellationToken token = default)
            => inner.GetAsync(key, token);

        public Task SetAsync(
            string key, byte[] value, DistributedCacheEntryOptions options, CancellationToken token = default)
            => inner.SetAsync(key, value, options, token);

        public Task RefreshAsync(string key, CancellationToken token = default)
            => inner.RefreshAsync(key, token);

        public byte[]? Get(string key) => inner.Get(key);

        public void Set(string key, byte[] value, DistributedCacheEntryOptions options)
            => inner.Set(key, value, options);

        public void Remove(string key) => inner.Remove(key);

        public void Refresh(string key) => inner.Refresh(key);
    }
}
