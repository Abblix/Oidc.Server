// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Threading;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Features.Storages;
using Microsoft.Extensions.Caching.Distributed;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.Storages;

public class DistributedCacheStorageTests
{
    private readonly Mock<IDistributedCache> _cache;
    private readonly Mock<IBinarySerializer> _serializer;
    private readonly DistributedCacheStorage _storage;

    public DistributedCacheStorageTests()
    {
        _cache = new Mock<IDistributedCache>(MockBehavior.Strict);
        _serializer = new Mock<IBinarySerializer>(MockBehavior.Strict);
        _storage = new DistributedCacheStorage(_cache.Object, _serializer.Object);
    }

    private class TestData
    {
        public string Value { get; set; } = string.Empty;
        public int Number { get; set; }
    }

    private static TestData CreateTestData(string value = "test", int number = 42)
        => new() { Value = value, Number = number };

    private static StorageOptions CreateStorageOptions(
        DateTimeOffset? absoluteExpiration = null,
        TimeSpan? absoluteExpirationRelativeToNow = null,
        TimeSpan? slidingExpiration = null)
        => new()
        {
            AbsoluteExpiration = absoluteExpiration,
            AbsoluteExpirationRelativeToNow = absoluteExpirationRelativeToNow,
            SlidingExpiration = slidingExpiration
        };

    [Fact]
    public async Task SetAsync_ShouldSerializeValue()
    {
        var key = "test_key";
        var value = CreateTestData();
        var options = CreateStorageOptions();
        var serializedBytes = new byte[] { 1, 2, 3, 4 };

        _serializer
            .Setup(s => s.Serialize(value))
            .Returns(serializedBytes);

        _cache
            .Setup(c => c.SetAsync(
                key,
                serializedBytes,
                It.IsAny<DistributedCacheEntryOptions>(),
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        await _storage.SetAsync(key, value, options);

        _serializer.Verify(s => s.Serialize(value), Times.Once);
    }

    [Fact]
    public async Task SetAsync_ShouldCallCacheSetAsync()
    {
        var key = "test_key";
        var value = CreateTestData();
        var options = CreateStorageOptions();
        var serializedBytes = new byte[] { 1, 2, 3, 4 };

        _serializer
            .Setup(s => s.Serialize(value))
            .Returns(serializedBytes);

        _cache
            .Setup(c => c.SetAsync(
                key,
                serializedBytes,
                It.IsAny<DistributedCacheEntryOptions>(),
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        await _storage.SetAsync(key, value, options);

        _cache.Verify(
            c => c.SetAsync(
                key,
                serializedBytes,
                It.IsAny<DistributedCacheEntryOptions>(),
                It.IsAny<CancellationToken>()),
            Times.Once);
    }

    [Fact]
    public async Task SetAsync_ShouldMapStorageOptionsToDistributedCacheOptions()
    {
        var key = "test_key";
        var value = CreateTestData();
        var absoluteExpiration = TimeProvider.System.GetUtcNow().AddHours(1);
        var relativeExpiration = TimeSpan.FromMinutes(30);
        var slidingExpiration = TimeSpan.FromMinutes(10);
        var options = CreateStorageOptions(
            absoluteExpiration: absoluteExpiration,
            absoluteExpirationRelativeToNow: relativeExpiration,
            slidingExpiration: slidingExpiration);
        DistributedCacheEntryOptions? capturedOptions = null;

        _serializer
            .Setup(s => s.Serialize(value))
            .Returns([1, 2, 3]);

        _cache
            .Setup(c => c.SetAsync(
                It.IsAny<string>(),
                It.IsAny<byte[]>(),
                It.IsAny<DistributedCacheEntryOptions>(),
                It.IsAny<CancellationToken>()))
            .Callback<string, byte[], DistributedCacheEntryOptions, CancellationToken>(
                (_, _, opts, _) => capturedOptions = opts)
            .Returns(Task.CompletedTask);

        await _storage.SetAsync(key, value, options);

        Assert.NotNull(capturedOptions);
        Assert.Equal(absoluteExpiration, capturedOptions.AbsoluteExpiration);
        Assert.Equal(relativeExpiration, capturedOptions.AbsoluteExpirationRelativeToNow);
        Assert.Equal(slidingExpiration, capturedOptions.SlidingExpiration);
    }

    [Fact]
    public async Task SetAsync_ShouldMapAbsoluteExpiration()
    {
        var key = "test_key";
        var value = CreateTestData();
        var absoluteExpiration = TimeProvider.System.GetUtcNow().AddDays(1);
        var options = CreateStorageOptions(absoluteExpiration: absoluteExpiration);
        DistributedCacheEntryOptions? capturedOptions = null;

        _serializer
            .Setup(s => s.Serialize(value))
            .Returns([1, 2, 3]);

        _cache
            .Setup(c => c.SetAsync(
                It.IsAny<string>(),
                It.IsAny<byte[]>(),
                It.IsAny<DistributedCacheEntryOptions>(),
                It.IsAny<CancellationToken>()))
            .Callback<string, byte[], DistributedCacheEntryOptions, CancellationToken>(
                (_, _, opts, _) => capturedOptions = opts)
            .Returns(Task.CompletedTask);

        await _storage.SetAsync(key, value, options);

        Assert.NotNull(capturedOptions);
        Assert.Equal(absoluteExpiration, capturedOptions.AbsoluteExpiration);
    }

    [Fact]
    public async Task SetAsync_ShouldMapAbsoluteExpirationRelativeToNow()
    {
        var key = "test_key";
        var value = CreateTestData();
        var relativeExpiration = TimeSpan.FromMinutes(45);
        var options = CreateStorageOptions(absoluteExpirationRelativeToNow: relativeExpiration);
        DistributedCacheEntryOptions? capturedOptions = null;

        _serializer
            .Setup(s => s.Serialize(value))
            .Returns([1, 2, 3]);

        _cache
            .Setup(c => c.SetAsync(
                It.IsAny<string>(),
                It.IsAny<byte[]>(),
                It.IsAny<DistributedCacheEntryOptions>(),
                It.IsAny<CancellationToken>()))
            .Callback<string, byte[], DistributedCacheEntryOptions, CancellationToken>(
                (_, _, opts, _) => capturedOptions = opts)
            .Returns(Task.CompletedTask);

        await _storage.SetAsync(key, value, options);

        Assert.NotNull(capturedOptions);
        Assert.Equal(relativeExpiration, capturedOptions.AbsoluteExpirationRelativeToNow);
    }

    [Fact]
    public async Task SetAsync_ShouldMapSlidingExpiration()
    {
        var key = "test_key";
        var value = CreateTestData();
        var slidingExpiration = TimeSpan.FromMinutes(20);
        var options = CreateStorageOptions(slidingExpiration: slidingExpiration);
        DistributedCacheEntryOptions? capturedOptions = null;

        _serializer
            .Setup(s => s.Serialize(value))
            .Returns([1, 2, 3]);

        _cache
            .Setup(c => c.SetAsync(
                It.IsAny<string>(),
                It.IsAny<byte[]>(),
                It.IsAny<DistributedCacheEntryOptions>(),
                It.IsAny<CancellationToken>()))
            .Callback<string, byte[], DistributedCacheEntryOptions, CancellationToken>(
                (_, _, opts, _) => capturedOptions = opts)
            .Returns(Task.CompletedTask);

        await _storage.SetAsync(key, value, options);

        Assert.NotNull(capturedOptions);
        Assert.Equal(slidingExpiration, capturedOptions.SlidingExpiration);
    }

    [Fact]
    public async Task SetAsync_WithNullKey_ShouldThrowArgumentNullException()
    {
        var value = CreateTestData();
        var options = CreateStorageOptions();

        await Assert.ThrowsAsync<ArgumentNullException>(
            async () => await _storage.SetAsync(null!, value, options));
    }

    [Fact]
    public async Task SetAsync_WithNullToken_ShouldUseCancellationTokenNone()
    {
        var key = "test_key";
        var value = CreateTestData();
        var options = CreateStorageOptions();
        var capturedToken = CancellationToken.None;

        _serializer
            .Setup(s => s.Serialize(value))
            .Returns([1, 2, 3]);

        _cache
            .Setup(c => c.SetAsync(
                It.IsAny<string>(),
                It.IsAny<byte[]>(),
                It.IsAny<DistributedCacheEntryOptions>(),
                It.IsAny<CancellationToken>()))
            .Callback<string, byte[], DistributedCacheEntryOptions, CancellationToken>(
                (_, _, _, token) => capturedToken = token)
            .Returns(Task.CompletedTask);

        await _storage.SetAsync(key, value, options, token: null);

        Assert.Equal(CancellationToken.None, capturedToken);
    }

    [Fact]
    public async Task SetAsync_WithProvidedToken_ShouldPassTokenToCache()
    {
        var key = "test_key";
        var value = CreateTestData();
        var options = CreateStorageOptions();
        using var cancellationTokenSource = new CancellationTokenSource();
        var expectedToken = cancellationTokenSource.Token;
        var capturedToken = CancellationToken.None;

        _serializer
            .Setup(s => s.Serialize(value))
            .Returns([1, 2, 3]);

        _cache
            .Setup(c => c.SetAsync(
                It.IsAny<string>(),
                It.IsAny<byte[]>(),
                It.IsAny<DistributedCacheEntryOptions>(),
                It.IsAny<CancellationToken>()))
            .Callback<string, byte[], DistributedCacheEntryOptions, CancellationToken>(
                (_, _, _, token) => capturedToken = token)
            .Returns(Task.CompletedTask);

        await _storage.SetAsync(key, value, options, expectedToken);

        Assert.Equal(expectedToken, capturedToken);
    }

    [Fact]
    public async Task GetAsync_WithValidKey_ShouldReturnDeserializedObject()
    {
        var key = "test_key";
        var expectedData = CreateTestData();
        var serializedBytes = new byte[] { 1, 2, 3, 4 };

        _cache
            .Setup(c => c.GetAsync(key, It.IsAny<CancellationToken>()))
            .ReturnsAsync(serializedBytes);

        _serializer
            .Setup(s => s.Deserialize<TestData>(serializedBytes))
            .Returns(expectedData);

        var result = await _storage.GetAsync<TestData>(key, removeOnRetrieval: false);

        Assert.Same(expectedData, result);
    }

    [Fact]
    public async Task GetAsync_WithNonExistentKey_ShouldReturnDefault()
    {
        var key = "non_existent_key";

        _cache
            .Setup(c => c.GetAsync(key, It.IsAny<CancellationToken>()))
            .ReturnsAsync((byte[]?)null);

        var result = await _storage.GetAsync<TestData>(key, removeOnRetrieval: false);

        Assert.Null(result);
    }

    [Fact]
    public async Task GetAsync_ShouldCallCacheGetAsyncOnce()
    {
        var key = "test_key";
        var serializedBytes = new byte[] { 1, 2, 3 };

        _cache
            .Setup(c => c.GetAsync(key, It.IsAny<CancellationToken>()))
            .ReturnsAsync(serializedBytes);

        _serializer
            .Setup(s => s.Deserialize<TestData>(serializedBytes))
            .Returns(CreateTestData());

        await _storage.GetAsync<TestData>(key, removeOnRetrieval: false);

        _cache.Verify(c => c.GetAsync(key, It.IsAny<CancellationToken>()), Times.Once);
    }

    [Fact]
    public async Task GetAsync_WhenDataExists_ShouldCallDeserialize()
    {
        var key = "test_key";
        var serializedBytes = new byte[] { 1, 2, 3 };

        _cache
            .Setup(c => c.GetAsync(key, It.IsAny<CancellationToken>()))
            .ReturnsAsync(serializedBytes);

        _serializer
            .Setup(s => s.Deserialize<TestData>(serializedBytes))
            .Returns(CreateTestData());

        await _storage.GetAsync<TestData>(key, removeOnRetrieval: false);

        _serializer.Verify(s => s.Deserialize<TestData>(serializedBytes), Times.Once);
    }

    [Fact]
    public async Task GetAsync_WhenDataIsNull_ShouldNotCallDeserialize()
    {
        var key = "non_existent_key";

        _cache
            .Setup(c => c.GetAsync(key, It.IsAny<CancellationToken>()))
            .ReturnsAsync((byte[]?)null);

        await _storage.GetAsync<TestData>(key, removeOnRetrieval: false);

        _serializer.Verify(s => s.Deserialize<TestData>(It.IsAny<byte[]>()), Times.Never);
    }

    [Fact]
    public async Task GetAsync_WithRemoveOnRetrievalTrue_ShouldRemoveFromCache()
    {
        var key = "test_key";
        var lockKey = $"Abblix.Utils.DistributedCacheExtensions:TryRemoveAsync:{key}";
        var serializedBytes = new byte[] { 1, 2, 3 };
        byte[]? capturedLockToken = null;

        _cache
            .Setup(c => c.GetAsync(key, It.IsAny<CancellationToken>()))
            .ReturnsAsync(serializedBytes);

        // Mock lock operations for atomic removal
        _cache
            .Setup(c => c.SetAsync(
                lockKey,
                It.IsAny<byte[]>(),
                It.IsAny<DistributedCacheEntryOptions>(),
                It.IsAny<CancellationToken>()))
            .Callback<string, byte[], DistributedCacheEntryOptions, CancellationToken>(
                (_, token, _, _) => capturedLockToken = token)
            .Returns(Task.CompletedTask);

        _cache
            .Setup(c => c.RemoveAsync(key, It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        _cache
            .Setup(c => c.GetAsync(lockKey, It.IsAny<CancellationToken>()))
            .ReturnsAsync(() => capturedLockToken);

        _cache
            .Setup(c => c.RemoveAsync(lockKey, It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        _serializer
            .Setup(s => s.Deserialize<TestData>(serializedBytes))
            .Returns(CreateTestData());

        await _storage.GetAsync<TestData>(key, removeOnRetrieval: true);

        _cache.Verify(c => c.SetAsync(lockKey, It.IsAny<byte[]>(), It.IsAny<DistributedCacheEntryOptions>(), It.IsAny<CancellationToken>()), Times.Once);
        _cache.Verify(c => c.RemoveAsync(key, It.IsAny<CancellationToken>()), Times.Once);
        _cache.Verify(c => c.GetAsync(lockKey, It.IsAny<CancellationToken>()), Times.Once);
        _cache.Verify(c => c.RemoveAsync(lockKey, It.IsAny<CancellationToken>()), Times.Once);
    }

    [Fact]
    public async Task GetAsync_WithRemoveOnRetrievalFalse_ShouldNotRemoveFromCache()
    {
        var key = "test_key";
        var serializedBytes = new byte[] { 1, 2, 3 };

        _cache
            .Setup(c => c.GetAsync(key, It.IsAny<CancellationToken>()))
            .ReturnsAsync(serializedBytes);

        _serializer
            .Setup(s => s.Deserialize<TestData>(serializedBytes))
            .Returns(CreateTestData());

        var result = await _storage.GetAsync<TestData>(key, removeOnRetrieval: false);

        Assert.NotNull(result);
        _cache.Verify(c => c.GetAsync(key, It.IsAny<CancellationToken>()), Times.Once);
        // MockBehavior.Strict ensures RemoveAsync is not called
    }

    [Fact]
    public async Task GetAsync_WithNullKey_ShouldThrowArgumentNullException()
    {
        await Assert.ThrowsAsync<ArgumentNullException>(
            async () => await _storage.GetAsync<TestData>(null!, removeOnRetrieval: false));
    }

    [Fact]
    public async Task GetAsync_WithNullToken_ShouldUseCancellationTokenNone()
    {
        const string key = "test_key";
        var capturedToken = CancellationToken.None;

        _cache
            .Setup(c => c.GetAsync(key, It.IsAny<CancellationToken>()))
            .Callback<string, CancellationToken>((_, token) => capturedToken = token)
            .ReturnsAsync((byte[]?)null);

        await _storage.GetAsync<TestData>(key, removeOnRetrieval: false, token: null);

        Assert.Equal(CancellationToken.None, capturedToken);
    }

    [Fact]
    public async Task RemoveAsync_ShouldCallCacheRemoveAsync()
    {
        var key = "test_key";

        _cache
            .Setup(c => c.RemoveAsync(key, It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        await _storage.RemoveAsync(key);

        _cache.Verify(c => c.RemoveAsync(key, It.IsAny<CancellationToken>()), Times.Once);
    }

    [Fact]
    public async Task RemoveAsync_WithNullToken_ShouldUseCancellationTokenNone()
    {
        var key = "test_key";
        var capturedToken = CancellationToken.None;

        _cache
            .Setup(c => c.RemoveAsync(key, It.IsAny<CancellationToken>()))
            .Callback<string, CancellationToken>((_, token) => capturedToken = token)
            .Returns(Task.CompletedTask);

        await _storage.RemoveAsync(key, token: null);

        Assert.Equal(CancellationToken.None, capturedToken);
    }

    [Fact]
    public async Task RemoveAsync_WithProvidedToken_ShouldPassTokenToCache()
    {
        var key = "test_key";
        using var cancellationTokenSource = new CancellationTokenSource();
        var expectedToken = cancellationTokenSource.Token;
        var capturedToken = CancellationToken.None;

        _cache
            .Setup(c => c.RemoveAsync(key, It.IsAny<CancellationToken>()))
            .Callback<string, CancellationToken>((_, token) => capturedToken = token)
            .Returns(Task.CompletedTask);

        await _storage.RemoveAsync(key, expectedToken);

        Assert.Equal(expectedToken, capturedToken);
    }

    [Fact]
    public async Task Integration_SetThenGet_ShouldReturnSameObject()
    {
        var key = "integration_key";
        var originalData = CreateTestData("integration_test", 123);
        var serializedBytes = new byte[] { 10, 20, 30 };
        var options = CreateStorageOptions(absoluteExpirationRelativeToNow: TimeSpan.FromMinutes(10));

        _serializer
            .Setup(s => s.Serialize(originalData))
            .Returns(serializedBytes);

        _cache
            .Setup(c => c.SetAsync(
                key,
                serializedBytes,
                It.IsAny<DistributedCacheEntryOptions>(),
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        _cache
            .Setup(c => c.GetAsync(key, It.IsAny<CancellationToken>()))
            .ReturnsAsync(serializedBytes);

        _serializer
            .Setup(s => s.Deserialize<TestData>(serializedBytes))
            .Returns(originalData);

        await _storage.SetAsync(key, originalData, options);
        var retrievedData = await _storage.GetAsync<TestData>(key, removeOnRetrieval: false);

        Assert.Same(originalData, retrievedData);
    }

    [Fact]
    public async Task Integration_SetThenGetWithRemoval_ShouldRemoveObject()
    {
        var key = "removal_key";
        var lockKey = $"Abblix.Utils.DistributedCacheExtensions:TryRemoveAsync:{key}";
        var data = CreateTestData();
        var serializedBytes = new byte[] { 1, 2, 3 };
        var options = CreateStorageOptions();

        _serializer
            .Setup(s => s.Serialize(data))
            .Returns(serializedBytes);

        _cache
            .Setup(c => c.SetAsync(
                key,
                serializedBytes,
                It.IsAny<DistributedCacheEntryOptions>(),
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        _cache
            .Setup(c => c.GetAsync(key, It.IsAny<CancellationToken>()))
            .ReturnsAsync(serializedBytes);

        _serializer
            .Setup(s => s.Deserialize<TestData>(serializedBytes))
            .Returns(data);

        // Mock lock operations for atomic removal
        byte[]? capturedLockToken = null;
        _cache
            .Setup(c => c.SetAsync(
                lockKey,
                It.IsAny<byte[]>(),
                It.IsAny<DistributedCacheEntryOptions>(),
                It.IsAny<CancellationToken>()))
            .Callback<string, byte[], DistributedCacheEntryOptions, CancellationToken>(
                (_, token, _, _) => capturedLockToken = token)
            .Returns(Task.CompletedTask);

        _cache
            .Setup(c => c.RemoveAsync(key, It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        _cache
            .Setup(c => c.GetAsync(lockKey, It.IsAny<CancellationToken>()))
            .ReturnsAsync(() => capturedLockToken);

        _cache
            .Setup(c => c.RemoveAsync(lockKey, It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        await _storage.SetAsync(key, data, options);
        await _storage.GetAsync<TestData>(key, removeOnRetrieval: true);

        _cache.Verify(c => c.RemoveAsync(key, It.IsAny<CancellationToken>()), Times.Once);
    }

    [Fact]
    public async Task Integration_MultipleDifferentKeys_ShouldStoreIndependently()
    {
        var key1 = "key_1";
        var key2 = "key_2";
        var data1 = CreateTestData("data_1", 100);
        var data2 = CreateTestData("data_2", 200);
        var bytes1 = new byte[] { 1, 1, 1 };
        var bytes2 = new byte[] { 2, 2, 2 };
        var options = CreateStorageOptions();

        _serializer
            .Setup(s => s.Serialize(data1))
            .Returns(bytes1);

        _serializer
            .Setup(s => s.Serialize(data2))
            .Returns(bytes2);

        _cache
            .Setup(c => c.SetAsync(
                key1,
                bytes1,
                It.IsAny<DistributedCacheEntryOptions>(),
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        _cache
            .Setup(c => c.SetAsync(
                key2,
                bytes2,
                It.IsAny<DistributedCacheEntryOptions>(),
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        _cache
            .Setup(c => c.GetAsync(key1, It.IsAny<CancellationToken>()))
            .ReturnsAsync(bytes1);

        _cache
            .Setup(c => c.GetAsync(key2, It.IsAny<CancellationToken>()))
            .ReturnsAsync(bytes2);

        _serializer
            .Setup(s => s.Deserialize<TestData>(bytes1))
            .Returns(data1);

        _serializer
            .Setup(s => s.Deserialize<TestData>(bytes2))
            .Returns(data2);

        await _storage.SetAsync(key1, data1, options);
        await _storage.SetAsync(key2, data2, options);
        var result1 = await _storage.GetAsync<TestData>(key1, removeOnRetrieval: false);
        var result2 = await _storage.GetAsync<TestData>(key2, removeOnRetrieval: false);

        Assert.Same(data1, result1);
        Assert.Same(data2, result2);
    }

    [Fact]
    public async Task Integration_DifferentStorageOptions_ShouldWorkCorrectly()
    {
        var key1 = "absolute_key";
        var key2 = "relative_key";
        var key3 = "sliding_key";
        var data = CreateTestData();
        var bytes = new byte[] { 1, 2, 3 };

        var absoluteOptions = CreateStorageOptions(
            absoluteExpiration: TimeProvider.System.GetUtcNow().AddHours(2));

        var relativeOptions = CreateStorageOptions(
            absoluteExpirationRelativeToNow: TimeSpan.FromMinutes(15));

        var slidingOptions = CreateStorageOptions(
            slidingExpiration: TimeSpan.FromMinutes(5));

        _serializer
            .Setup(s => s.Serialize(data))
            .Returns(bytes);

        _cache
            .Setup(c => c.SetAsync(
                key1,
                bytes,
                It.Is<DistributedCacheEntryOptions>(o => o.AbsoluteExpiration != null),
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        _cache
            .Setup(c => c.SetAsync(
                key2,
                bytes,
                It.Is<DistributedCacheEntryOptions>(o => o.AbsoluteExpirationRelativeToNow != null),
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        _cache
            .Setup(c => c.SetAsync(
                key3,
                bytes,
                It.Is<DistributedCacheEntryOptions>(o => o.SlidingExpiration != null),
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        await _storage.SetAsync(key1, data, absoluteOptions);
        await _storage.SetAsync(key2, data, relativeOptions);
        await _storage.SetAsync(key3, data, slidingOptions);

        _cache.Verify(c => c.SetAsync(
            key1,
            bytes,
            It.Is<DistributedCacheEntryOptions>(o => o.AbsoluteExpiration != null),
            It.IsAny<CancellationToken>()),
            Times.Once);

        _cache.Verify(c => c.SetAsync(
            key2,
            bytes,
            It.Is<DistributedCacheEntryOptions>(o => o.AbsoluteExpirationRelativeToNow != null),
            It.IsAny<CancellationToken>()),
            Times.Once);

        _cache.Verify(c => c.SetAsync(
            key3,
            bytes,
            It.Is<DistributedCacheEntryOptions>(o => o.SlidingExpiration != null),
            It.IsAny<CancellationToken>()),
            Times.Once);
    }
}
