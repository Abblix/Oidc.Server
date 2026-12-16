// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Text;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Options;

namespace Abblix.Utils.UnitTests;

// The get-and-remove protocol only narrows the window in which two callers both take one value; it does not
// close it.
public class DistributedCacheExtensionsTests
{
	private static IDistributedCache CreateCache()
	{
		var options = Options.Create(new MemoryDistributedCacheOptions());
		return new MemoryDistributedCache(options);
	}

	[Fact]
	public async Task TryGetAndRemoveAsync_ValueExists_ReturnsValueAndRemovesIt()
	{
		var cache = CreateCache();
		const string key = "test-key";
		var value = Encoding.UTF8.GetBytes("test-value");
		await cache.SetAsync(key, value, TestContext.Current.CancellationToken);

		var result = await cache.TryGetAndRemoveAsync(key, cancellationToken: TestContext.Current.CancellationToken);

		Assert.NotNull(result);
		Assert.Equal(value, result);

		var afterRemove = await cache.GetAsync(key, TestContext.Current.CancellationToken);
		Assert.Null(afterRemove);
	}

	[Fact]
	public async Task TryGetAndRemoveAsync_ValueDoesNotExist_ReturnsNull()
	{
		var cache = CreateCache();
		const string key = "nonexistent-key";

		var result = await cache.TryGetAndRemoveAsync(key, cancellationToken: TestContext.Current.CancellationToken);

		Assert.Null(result);
	}

	[Fact]
	public async Task TryGetAndRemoveAsync_ConcurrentCalls_OnlyOneSucceeds()
	{
		var cache = CreateCache();
		const string key = "concurrent-key";
		var value = Encoding.UTF8.GetBytes("concurrent-value");
		await cache.SetAsync(key, value, TestContext.Current.CancellationToken);

		var tasks = Enumerable.Range(0, 10)
			.Select(_ => cache.TryGetAndRemoveAsync(key, cancellationToken: TestContext.Current.CancellationToken))
			.ToArray();

		var results = await Task.WhenAll(tasks);

		var successfulResults = results.Where(r => r != null).ToArray();
		Assert.Single(successfulResults);
		Assert.Equal(value, successfulResults[0]);

		Assert.Equal(9, results.Count(r => r == null));

		var afterRemove = await cache.GetAsync(key, TestContext.Current.CancellationToken);
		Assert.Null(afterRemove);
	}

	[Fact]
	public async Task TryGetAndRemoveAsync_LockExpires_DoesNotLeakLocks()
	{
		var cache = CreateCache();
		const string key = "lock-expiry-key";
		var value = Encoding.UTF8.GetBytes("lock-expiry-value");
		await cache.SetAsync(key, value, TestContext.Current.CancellationToken);

		var result = await cache.TryGetAndRemoveAsync(key, cancellationToken: TestContext.Current.CancellationToken);

		Assert.NotNull(result);
		Assert.Equal(value, result);

		// Longer than the lock lives.
		await Task.Delay(TimeSpan.FromSeconds(6), TestContext.Current.CancellationToken);

		var lockKey = $"lock:{key}";
		var lockValue = await cache.GetAsync(lockKey, TestContext.Current.CancellationToken);
		Assert.Null(lockValue);
	}

	[Fact]
	public async Task TryGetAndRemoveAsync_MultipleKeys_IndependentOperations()
	{
		var cache = CreateCache();
		const string key1 = "key1";
		const string key2 = "key2";
		var value1 = Encoding.UTF8.GetBytes("value1");
		var value2 = Encoding.UTF8.GetBytes("value2");
		await cache.SetAsync(key1, value1, TestContext.Current.CancellationToken);
		await cache.SetAsync(key2, value2, TestContext.Current.CancellationToken);

		var task1 = cache.TryGetAndRemoveAsync(key1, cancellationToken: TestContext.Current.CancellationToken);
		var task2 = cache.TryGetAndRemoveAsync(key2, cancellationToken: TestContext.Current.CancellationToken);
		var results = await Task.WhenAll(task1, task2);

		Assert.NotNull(results[0]);
		Assert.NotNull(results[1]);
		Assert.Equal(value1, results[0]);
		Assert.Equal(value2, results[1]);

		Assert.Null(await cache.GetAsync(key1, TestContext.Current.CancellationToken));
		Assert.Null(await cache.GetAsync(key2, TestContext.Current.CancellationToken));
	}

	[Fact]
	public async Task TryGetAndRemoveAsync_EmptyValue_ReturnsEmptyArray()
	{
		var cache = CreateCache();
		const string key = "empty-key";
		var emptyValue = Array.Empty<byte>();
		await cache.SetAsync(key, emptyValue, TestContext.Current.CancellationToken);

		var result = await cache.TryGetAndRemoveAsync(key, cancellationToken: TestContext.Current.CancellationToken);

		Assert.NotNull(result);
		Assert.Empty(result);

		var afterRemove = await cache.GetAsync(key, TestContext.Current.CancellationToken);
		Assert.Null(afterRemove);
	}

	[Fact]
	public async Task TryGetAndRemoveAsync_CancellationToken_PassedToUnderlyingOperations()
	{
		var cache = CreateCache();
		const string key = "cancellation-key";
		var value = Encoding.UTF8.GetBytes("cancellation-value");
		await cache.SetAsync(key, value, TestContext.Current.CancellationToken);
		using var cts = new CancellationTokenSource();

		var result = await cache.TryGetAndRemoveAsync(key, cancellationToken: cts.Token);

		Assert.NotNull(result);
		Assert.Equal(value, result);
	}

	[Fact]
	public async Task TryGetAndRemoveAsync_NullCache_ThrowsArgumentNullException()
	{
		IDistributedCache? cache = null;

		await Assert.ThrowsAsync<ArgumentNullException>(async () =>
			await cache!.TryGetAndRemoveAsync("key", cancellationToken: TestContext.Current.CancellationToken));
	}

	[Fact]
	public async Task TryGetAndRemoveAsync_NullKey_ThrowsArgumentNullException()
	{
		var cache = CreateCache();

		await Assert.ThrowsAsync<ArgumentNullException>(async () =>
			await cache.TryGetAndRemoveAsync(null!, cancellationToken: TestContext.Current.CancellationToken));
	}

	[Fact]
	public async Task TryGetAndRemoveAsync_HighConcurrency_AllButOneThreadLose()
	{
		var cache = CreateCache();
		const string key = "high-concurrency-key";
		var value = Encoding.UTF8.GetBytes("high-concurrency-value");
		await cache.SetAsync(key, value, TestContext.Current.CancellationToken);

		var tasks = Enumerable.Range(0, 100)
			.Select(_ => cache.TryGetAndRemoveAsync(key, cancellationToken: TestContext.Current.CancellationToken))
			.ToArray();

		var results = await Task.WhenAll(tasks);

		var winners = results.Where(r => r != null).ToArray();
		Assert.Single(winners);
		Assert.Equal(value, winners[0]);

		Assert.Equal(99, results.Count(r => r == null));
	}

	[Fact]
	public async Task TryGetAndRemoveAsync_SequentialCalls_SecondCallReturnsNull()
	{
		var cache = CreateCache();
		const string key = "sequential-key";
		var value = Encoding.UTF8.GetBytes("sequential-value");
		await cache.SetAsync(key, value, TestContext.Current.CancellationToken);

		var firstResult = await cache.TryGetAndRemoveAsync(key, cancellationToken: TestContext.Current.CancellationToken);
		var secondResult = await cache.TryGetAndRemoveAsync(key, cancellationToken: TestContext.Current.CancellationToken);

		Assert.NotNull(firstResult);
		Assert.Equal(value, firstResult);
		Assert.Null(secondResult);
	}

	[Fact]
	public async Task TryRemoveAsync_KeyDoesNotExist_ReturnsFalse()
	{
		// Removing an absent key must report false: RFC 6749 4.1.2 requires single use of an authorization code, and
		// this codebase chooses the same for a device_code.
		var cache = CreateCache();

		var result = await cache.TryRemoveAsync("nonexistent-key", cancellationToken: TestContext.Current.CancellationToken);

		Assert.False(result);
	}

	[Fact]
	public async Task TryRemoveAsync_KeyExists_RemovesAndReturnsTrue()
	{
		var cache = CreateCache();
		const string key = "present-key";
		await cache.SetAsync(key, Encoding.UTF8.GetBytes("v"), TestContext.Current.CancellationToken);

		var result = await cache.TryRemoveAsync(key, cancellationToken: TestContext.Current.CancellationToken);

		Assert.True(result);
		Assert.Null(await cache.GetAsync(key, TestContext.Current.CancellationToken));
	}

	[Fact]
	public async Task TryRemoveAsync_SecondSequentialCall_ReturnsFalse()
	{
		// Exactly-once holds across non-overlapping removals too, where the second call's own lock token survives.
		var cache = CreateCache();
		const string key = "once-key";
		await cache.SetAsync(key, Encoding.UTF8.GetBytes("v"), TestContext.Current.CancellationToken);

		var first = await cache.TryRemoveAsync(key, cancellationToken: TestContext.Current.CancellationToken);
		var second = await cache.TryRemoveAsync(key, cancellationToken: TestContext.Current.CancellationToken);

		Assert.True(first);
		Assert.False(second);
	}

	[Fact]
	public async Task TrySetIfAbsentAsync_FreeKey_WritesTheValueAndSaysSo()
	{
		var cache = CreateCache();
		var key = "claimed-" + Guid.NewGuid().ToString("N");
		var value = Encoding.UTF8.GetBytes("mine");

		var wrote = await cache.TrySetIfAbsentAsync(
			key, value, new (), TestContext.Current.CancellationToken);

		Assert.True(wrote);
		Assert.Equal(value, await cache.GetAsync(key, TestContext.Current.CancellationToken));
	}

	[Fact]
	public async Task TrySetIfAbsentAsync_TakenKey_KeepsTheFirstValue()
	{
		var cache = CreateCache();
		var key = "claimed-" + Guid.NewGuid().ToString("N");
		var first = Encoding.UTF8.GetBytes("first");

		await cache.TrySetIfAbsentAsync(key, first, new (), TestContext.Current.CancellationToken);

		var wrote = await cache.TrySetIfAbsentAsync(
			key, Encoding.UTF8.GetBytes("second"), new (), TestContext.Current.CancellationToken);

		// The stored value is read too: a claim that overwrote would also report false.
		Assert.False(wrote);
		Assert.Equal(first, await cache.GetAsync(key, TestContext.Current.CancellationToken));
	}

	[Fact]
	public async Task TrySetIfAbsentAsync_ManyCallersAtOnce_ExactlyOneIsToldItWrote()
	{
		var cache = CreateCache();
		var key = "claimed-" + Guid.NewGuid().ToString("N");

		var claims = await Task.WhenAll(
			Enumerable.Range(0, 16).Select(i => Task.Run(
				() => cache.TrySetIfAbsentAsync(
					key,
					Encoding.UTF8.GetBytes("caller-" + i),
					new (),
					TestContext.Current.CancellationToken),
				TestContext.Current.CancellationToken)));

		Assert.Equal(1, claims.Count(wrote => wrote));
	}

	[Fact]
	public async Task TryExtendAsync_EmptyKey_WritesNothingAndSaysSo()
	{
		var cache = CreateCache();
		var key = "kept-" + Guid.NewGuid().ToString("N");

		var extended = await cache.TryExtendAsync(key, new (), TestContext.Current.CancellationToken);

		Assert.False(extended);
		Assert.Null(await cache.GetAsync(key, TestContext.Current.CancellationToken));
	}

	[Fact]
	public async Task TryExtendAsync_HeldKey_WritesTheSameValueUnderTheNewPolicy()
	{
		var cache = new RecordsWrites();
		var value = Encoding.UTF8.GetBytes("kept");
		await cache.SetAsync("kept", value, new (), TestContext.Current.CancellationToken);
		var longer = new DistributedCacheEntryOptions { AbsoluteExpiration = DateTimeOffset.UnixEpoch.AddYears(60) };

		var extended = await cache.TryExtendAsync("kept", longer, TestContext.Current.CancellationToken);

		Assert.True(extended);
		Assert.Equal(value, cache.Value);
		Assert.Same(longer, cache.Options);
	}

	[Fact]
	public async Task TryReplaceAsync_KeyHoldingTheExpectedBytes_IsReplaced()
	{
		var cache = new RecordsWrites();
		await cache.SetAsync("cutoff", Encoding.UTF8.GetBytes("earlier"), new (), TestContext.Current.CancellationToken);
		var options = new DistributedCacheEntryOptions { AbsoluteExpiration = DateTimeOffset.UnixEpoch.AddYears(60) };

		var replaced = await cache.TryReplaceAsync(
			"cutoff",
			current => Encoding.UTF8.GetString(current) == "earlier",
			Encoding.UTF8.GetBytes("later"),
			options,
			TestContext.Current.CancellationToken);

		Assert.True(replaced);
		Assert.Equal("later", Encoding.UTF8.GetString(cache.Value.NotNull(nameof(cache.Value))));
		Assert.Same(options, cache.Options);
	}

	[Fact]
	public async Task TryReplaceAsync_KeyHoldingOtherBytes_IsLeftAsItIs()
	{
		var cache = CreateCache();
		var key = "cutoff-" + Guid.NewGuid().ToString("N");
		await cache.SetAsync(key, Encoding.UTF8.GetBytes("written since"), new (), TestContext.Current.CancellationToken);

		var replaced = await cache.TryReplaceAsync(
			key,
			current => Encoding.UTF8.GetString(current) == "read before",
			Encoding.UTF8.GetBytes("decided on the old read"),
			new (),
			TestContext.Current.CancellationToken);

		Assert.False(replaced);
		Assert.Equal("written since", Encoding.UTF8.GetString(
			(await cache.GetAsync(key, TestContext.Current.CancellationToken)).NotNull(key)));
	}

	[Fact]
	public async Task TryReplaceAsync_EmptyKey_WritesNothingAndSaysSo()
	{
		var cache = CreateCache();
		var key = "cutoff-" + Guid.NewGuid().ToString("N");

		var replaced = await cache.TryReplaceAsync(
			key,
			_ => true,
			Encoding.UTF8.GetBytes("later"),
			new (),
			TestContext.Current.CancellationToken);

		Assert.False(replaced);
		Assert.Null(await cache.GetAsync(key, TestContext.Current.CancellationToken));
	}

	// A claim made between the extension's read and its write must wait, or the extension writes over its value.
	[Fact]
	public async Task TryExtendAsync_AClaimDuringTheExtension_IsNotWrittenOver()
	{
		var cache = new StartsAClaimAtTheFirstRead(CreateCache());
		await cache.SetAsync("kept", Encoding.UTF8.GetBytes("first"), new (), TestContext.Current.CancellationToken);

		await cache.TryExtendAsync("kept", new (), TestContext.Current.CancellationToken);
		var wrote = await cache.Claim.NotNull(nameof(cache.Claim));

		Assert.False(wrote);
		Assert.Equal("first", Encoding.UTF8.GetString(
			(await cache.GetAsync("kept", TestContext.Current.CancellationToken)).NotNull("kept")));
	}

	// At the first read, empties the key as an expiry would and starts a claim of it, giving the claim time to
	// finish before the read returns.
	private sealed class StartsAClaimAtTheFirstRead(IDistributedCache inner) : IDistributedCache
	{
		private int _reads;

		public Task<bool>? Claim { get; private set; }

		public async Task<byte[]?> GetAsync(string key, CancellationToken token = default)
		{
			var read = await inner.GetAsync(key, token);
			if (Interlocked.Increment(ref _reads) == 1)
			{
				await inner.RemoveAsync(key, token);
				Claim = Task.Run(
					() => this.TrySetIfAbsentAsync(key, Encoding.UTF8.GetBytes("second"), new (), token), token);
				await Task.WhenAny(Claim, Task.Delay(TimeSpan.FromMilliseconds(500), token));
			}

			return read;
		}

		public byte[]? Get(string key) => inner.Get(key);
		public void Set(string key, byte[] value, DistributedCacheEntryOptions options) => inner.Set(key, value, options);

		public Task SetAsync(
			string key, byte[] value, DistributedCacheEntryOptions options, CancellationToken token = default)
			=> inner.SetAsync(key, value, options, token);

		public void Refresh(string key) => inner.Refresh(key);
		public Task RefreshAsync(string key, CancellationToken token = default) => inner.RefreshAsync(key, token);
		public void Remove(string key) => inner.Remove(key);
		public Task RemoveAsync(string key, CancellationToken token = default) => inner.RemoveAsync(key, token);
	}

	[Fact]
	public async Task TryExtendAsync_NullCache_ThrowsArgumentNullException()
	{
		IDistributedCache? cache = null;

		await Assert.ThrowsAsync<ArgumentNullException>(async () =>
			await cache!.TryExtendAsync("key", new (), TestContext.Current.CancellationToken));
	}

	private sealed class RecordsWrites : IDistributedCache
	{
		public byte[]? Value { get; private set; }
		public DistributedCacheEntryOptions? Options { get; private set; }

		public byte[]? Get(string key) => Value;
		public Task<byte[]?> GetAsync(string key, CancellationToken token = default) => Task.FromResult(Value);

		public void Set(string key, byte[] value, DistributedCacheEntryOptions options)
			=> (Value, Options) = (value, options);

		public Task SetAsync(
			string key, byte[] value, DistributedCacheEntryOptions options, CancellationToken token = default)
		{
			Set(key, value, options);
			return Task.CompletedTask;
		}

		public void Refresh(string key) => throw new NotSupportedException();
		public Task RefreshAsync(string key, CancellationToken token = default) => throw new NotSupportedException();
		public void Remove(string key) => throw new NotSupportedException();
		public Task RemoveAsync(string key, CancellationToken token = default) => throw new NotSupportedException();
	}

	[Fact]
	public async Task TrySetIfAbsentAsync_NullCache_ThrowsArgumentNullException()
	{
		IDistributedCache? cache = null;

		await Assert.ThrowsAsync<ArgumentNullException>(async () =>
			await cache!.TrySetIfAbsentAsync(
				"key", [1], new (), TestContext.Current.CancellationToken));
	}

	[Fact]
	public async Task TrySetIfAbsentAsync_NullKey_ThrowsArgumentNullException()
	{
		var cache = CreateCache();

		await Assert.ThrowsAsync<ArgumentNullException>(async () =>
			await cache.TrySetIfAbsentAsync(
				null!, [1], new (), TestContext.Current.CancellationToken));
	}

	[Fact]
	public async Task TryAddAsync_NewKey_MarksAndReturnsTrue()
	{
		var cache = CreateCache();
		const string key = "first-sighting";

		var result = await cache.TryAddAsync(
			key, TimeSpan.FromMinutes(5), TestContext.Current.CancellationToken);

		Assert.True(result);
		Assert.NotNull(await cache.GetAsync(key, TestContext.Current.CancellationToken));
	}

	[Fact]
	public async Task TryAddAsync_SecondSequentialCall_ReturnsFalse()
	{
		var cache = CreateCache();
		const string key = "repeat-sighting";

		var first = await cache.TryAddAsync(
			key, TimeSpan.FromMinutes(5), TestContext.Current.CancellationToken);
		var second = await cache.TryAddAsync(
			key, TimeSpan.FromMinutes(5), TestContext.Current.CancellationToken);

		Assert.True(first);
		Assert.False(second);
	}

	[Fact]
	public async Task TryAddAsync_NonPositiveTimeToLive_StillMarks()
	{
		// Without the floor, AbsoluteExpirationRelativeToNow would reject the non-positive lifetime, and the
		// sighting would throw instead of being recorded.
		var cache = CreateCache();

		Assert.True(await cache.TryAddAsync(
			"zero-ttl", TimeSpan.Zero, TestContext.Current.CancellationToken));
		Assert.True(await cache.TryAddAsync(
			"negative-ttl", TimeSpan.FromSeconds(-30), TestContext.Current.CancellationToken));

		Assert.NotNull(await cache.GetAsync("zero-ttl", TestContext.Current.CancellationToken));
		Assert.NotNull(await cache.GetAsync("negative-ttl", TestContext.Current.CancellationToken));
	}

	[Fact]
	public async Task TryAddAsync_NullCache_ThrowsArgumentNullException()
	{
		IDistributedCache? cache = null;

		await Assert.ThrowsAsync<ArgumentNullException>(async () =>
			await cache!.TryAddAsync("key", TimeSpan.FromMinutes(1), TestContext.Current.CancellationToken));
	}

	[Fact]
	public async Task TryAddAsync_NullKey_ThrowsArgumentNullException()
	{
		var cache = CreateCache();

		await Assert.ThrowsAsync<ArgumentNullException>(async () =>
			await cache.TryAddAsync(null!, TimeSpan.FromMinutes(1), TestContext.Current.CancellationToken));
	}
}
