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

// Serializing callers on one key closes only one way a value goes with nobody told: a claim can still expire, and
// the store can still fail after the removal.
public class RedemptionSerializationTests
{
	// A key per test: the gate table is static, so a test failing while holding a shared key would hang every later
	// one, and a hung test is reported as a smaller suite with nothing failing.
	private readonly string _suffix = Guid.NewGuid().ToString("N");

	private string Key => $"the-authorization-{_suffix}";

	private static IDistributedCache CreateCache()
		=> new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));

	// Bounded: Assert.ThrowsAsync alone waits forever on a caller that never answers, and a hung test stops the
	// runner, which then prints no summary at all.
	private static async Task<TException> ThrewAsync<TException>(Task caller)
		where TException : Exception
	{
		var finished = await Task.WhenAny(
			caller, Task.Delay(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken));

		Assert.True(ReferenceEquals(finished, caller), "the caller never answered");
		return await Assert.ThrowsAnyAsync<TException>(() => caller);
	}

	// Bounded: a hung test takes the rest of its class with it, and the run then reports fewer tests and no
	// failures, which is indistinguishable from a pass.
	private static async Task<bool> AnsweredAsync(Task<bool> caller)
	{
		var finished = await Task.WhenAny(
			caller, Task.Delay(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken));

		Assert.True(ReferenceEquals(finished, caller), "the caller never answered");
		return await caller;
	}

	// The control: without it, a serialized second caller could not be told from a gate that lets nobody through.
	[Fact]
	public async Task TryRemoveAsync_OneCaller_TakesTheValue()
	{
		var cache = CreateCache();
		await cache.SetAsync(Key, Encoding.UTF8.GetBytes("value"), TestContext.Current.CancellationToken);

		Assert.True(await cache.TryRemoveAsync(Key, cancellationToken: TestContext.Current.CancellationToken));
		Assert.Null(await cache.GetAsync(Key, TestContext.Current.CancellationToken));
	}

	[Fact]
	public async Task TryRemoveAsync_SameKey_TheSecondCallerWaitsOutsideTheProtocol()
	{
		var inner = CreateCache();
		await inner.SetAsync(Key, Encoding.UTF8.GetBytes("value"), TestContext.Current.CancellationToken);
		var cache = new ParkOnValueRead(inner, Key);

		// The first caller enters and parks at its read of the value, holding the key.
		var first = cache.TryRemoveAsync(Key, cancellationToken: TestContext.Current.CancellationToken);
		await cache.WaitUntilEnteredAsync(1);

		// The second is started and given a real window of time to get in. It does not: one caller is
		// inside the protocol, not two, which is the whole property.
		var second = cache.TryRemoveAsync(Key, cancellationToken: TestContext.Current.CancellationToken);
		Assert.False(await cache.EnteredWithinWindowAsync(2));

		cache.ResumeNext();
		Assert.True(await AnsweredAsync(first));

		await cache.WaitUntilEnteredAsync(2);
		Assert.True(
			cache.ResumesBefore(2) >= 1,
			$"caller 2 entered after {cache.ResumesBefore(2)} releases, so it was never held out");
		cache.ResumeNext();
		Assert.False(await AnsweredAsync(second));
	}

	// Driven rather than raced: the protocol already picks at most one winner in almost every arrangement, so the
	// arrangement with NO winner has to be built to be seen.
	[Fact]
	public async Task TryRemoveAsync_TwoCallersOnOneKey_SomebodyIsToldTheyTookIt()
	{
		var inner = CreateCache();
		await inner.SetAsync(Key, Encoding.UTF8.GetBytes("value"), TestContext.Current.CancellationToken);
		var cache = new ParkOnValueRead(inner, Key);

		var first = cache.TryRemoveAsync(Key, cancellationToken: TestContext.Current.CancellationToken);
		await cache.WaitUntilEnteredAsync(1);

		var second = cache.TryRemoveAsync(Key, cancellationToken: TestContext.Current.CancellationToken);

		// Give the second a real window to get in beside the first. Under a gate it does not; without one
		// it does, and that is the arrangement in which the value is lost.
		Assert.False(await cache.EnteredWithinWindowAsync(2));

		// Let the first FINISH before resuming the second: resumed together, the second can read before the removal
		// and win by luck with no serialization at all.
		cache.ResumeNext();
		var firstWon = await AnsweredAsync(first);

		// Serialized, the second only reaches its read now; unserialized it has been parked since before
		// the first ran. Either way its gate is the next one out.
		await cache.WaitUntilEnteredAsync(2);
		Assert.True(
			cache.ResumesBefore(2) >= 1,
			$"caller 2 entered after {cache.ResumesBefore(2)} releases, so it was never held out");
		cache.ResumeNext();
		var secondWon = await AnsweredAsync(second);

		Assert.Null(await inner.GetAsync(Key, TestContext.Current.CancellationToken));

		var winners = (firstWon ? 1 : 0) + (secondWon ? 1 : 0);
		Assert.True(winners == 1, $"the value was removed and {winners} callers were told they took it");
	}

	// Gates live only while calls are in flight, so the table stays the size of the traffic rather than of every
	// authorization ever issued.
	[Fact]
	public async Task TryRemoveAsync_AfterTheCallsFinish_NoGateIsLeftBehind()
	{
		var cache = CreateCache();

		foreach (var key in new[] { $"one-{_suffix}", $"two-{_suffix}", $"three-{_suffix}" })
		{
			await cache.SetAsync(key, Encoding.UTF8.GetBytes("value"), TestContext.Current.CancellationToken);
			Assert.True(await cache.TryRemoveAsync(key, cancellationToken: TestContext.Current.CancellationToken));
		}

		Assert.Equal(0, LiveGatesForThisTest());
	}

	// Only this test's keys are counted, under the table's lock: other tests redeem their own keys at the same
	// time, and a bare Count would race them.
	private int LiveGatesForThisTest()
	{
		lock (DistributedCacheExtensions.Gates)
		{
			return DistributedCacheExtensions.Gates.Keys.Count(key => key.Contains(_suffix, StringComparison.Ordinal));
		}
	}

	// The lock can expire with no competitor: a stalled call, a collection pause or a starved pool between writing
	// the lock token and reading it back is enough.
	[Fact]
	public async Task TryRemoveAsync_TheLockExpiresMidProtocol_OneCallerAloneLosesTheValue()
	{
		var inner = CreateCache();
		await inner.SetAsync(Key, Encoding.UTF8.GetBytes("value"), TestContext.Current.CancellationToken);

		var cache = new SlowValueRead(inner, Key, TimeSpan.FromMilliseconds(200));

		var won = await cache.TryRemoveAsync(
			Key,
			lockTimeout: TimeSpan.FromMilliseconds(50),
			cancellationToken: TestContext.Current.CancellationToken);

		// Both halves, because either one alone reads as something else: a false with the value still
		// there is an ordinary refusal, and a missing value with a true is a normal redemption.
		Assert.False(won);
		Assert.Null(await inner.GetAsync(Key, TestContext.Current.CancellationToken));
	}

	// The control for TryRemoveAsync_TheLockExpiresMidProtocol_OneCallerAloneLosesTheValue: what that one measures
	// is the expiry and not the delay.
	[Fact]
	public async Task TryRemoveAsync_TheLockOutlivesTheProtocol_TheOneCallerWins()
	{
		var inner = CreateCache();
		await inner.SetAsync(Key, Encoding.UTF8.GetBytes("value"), TestContext.Current.CancellationToken);

		var cache = new SlowValueRead(inner, Key, TimeSpan.FromMilliseconds(200));

		var won = await cache.TryRemoveAsync(
			Key,
			lockTimeout: TimeSpan.FromSeconds(30),
			cancellationToken: TestContext.Current.CancellationToken);

		Assert.True(won);
		Assert.Null(await inner.GetAsync(Key, TestContext.Current.CancellationToken));
	}

	// Delaying one read makes the protocol outlast its own lock without the test waiting out a real timeout.
	private sealed class SlowValueRead(IDistributedCache inner, string slowKey, TimeSpan delay) : IDistributedCache
	{
		public async Task<byte[]?> GetAsync(string key, CancellationToken token = default)
		{
			if (key == slowKey) await Task.Delay(delay, token);
			return await inner.GetAsync(key, token);
		}

		public Task SetAsync(
			string key, byte[] value, DistributedCacheEntryOptions options, CancellationToken token = default)
			=> inner.SetAsync(key, value, options, token);

		public Task RemoveAsync(string key, CancellationToken token = default) => inner.RemoveAsync(key, token);

		public Task RefreshAsync(string key, CancellationToken token = default) => inner.RefreshAsync(key, token);

		public byte[]? Get(string key) => inner.Get(key);

		public void Set(string key, byte[] value, DistributedCacheEntryOptions options)
			=> inner.Set(key, value, options);

		public void Remove(string key) => inner.Remove(key);

		public void Refresh(string key) => inner.Refresh(key);
	}

	// No serialization or lock lifetime reaches this: the protocol makes more round trips after the removal, and a
	// fault there leaves the value gone and nobody told they took it.
	[Fact]
	public async Task TryRemoveAsync_TheStoreFaultsAfterTheRemoval_TheValueIsGoneAndNobodyIsTold()
	{
		var inner = CreateCache();
		await inner.SetAsync(Key, Encoding.UTF8.GetBytes("value"), TestContext.Current.CancellationToken);

		var cache = new FaultAfterValueRemoval(inner, Key);

		await Assert.ThrowsAsync<TimeoutException>(
			() => cache.TryRemoveAsync(Key, cancellationToken: TestContext.Current.CancellationToken));

		// The half that matters: the caller got no answer AND the value is gone. Either alone is ordinary -
		// a fault before the removal loses nothing, and a false over a present value is a plain refusal.
		Assert.Null(await inner.GetAsync(Key, TestContext.Current.CancellationToken));
	}

	// The first read after the value is removed is the lock read-back, and that one faults.
	private sealed class FaultAfterValueRemoval(IDistributedCache inner, string valueKey) : IDistributedCache
	{
		private bool _removed;

		public async Task RemoveAsync(string key, CancellationToken token = default)
		{
			await inner.RemoveAsync(key, token);
			if (key == valueKey) _removed = true;
		}

		public async Task<byte[]?> GetAsync(string key, CancellationToken token = default)
		{
			if (_removed) throw new TimeoutException("the store stopped answering after the removal");
			return await inner.GetAsync(key, token);
		}

		public Task SetAsync(
			string key, byte[] value, DistributedCacheEntryOptions options, CancellationToken token = default)
			=> inner.SetAsync(key, value, options, token);

		public Task RefreshAsync(string key, CancellationToken token = default) => inner.RefreshAsync(key, token);

		public byte[]? Get(string key) => inner.Get(key);

		public void Set(string key, byte[] value, DistributedCacheEntryOptions options)
			=> inner.Set(key, value, options);

		public void Remove(string key) => inner.Remove(key);

		public void Refresh(string key) => inner.Refresh(key);
	}

	// A gate shared across keys would serialize the whole endpoint rather than one redemption.
	[Fact]
	public async Task TryRemoveAsync_DifferentKeys_DoNotWaitOnEachOther()
	{
		var first = $"{Key}-first";
		var second = $"{Key}-second";

		var inner = CreateCache();
		await inner.SetAsync(first, Encoding.UTF8.GetBytes("a"), TestContext.Current.CancellationToken);
		await inner.SetAsync(second, Encoding.UTF8.GetBytes("b"), TestContext.Current.CancellationToken);
		var cache = new ParkOnValueRead(inner, first, second);

		var a = cache.TryRemoveAsync(first, cancellationToken: TestContext.Current.CancellationToken);
		var b = cache.TryRemoveAsync(second, cancellationToken: TestContext.Current.CancellationToken);

		// The second gets in with nobody released, the inverse of the same-key rows: under a gate shared across keys
		// it would still be waiting.
		await cache.WaitUntilEnteredAsync(2);
		Assert.Equal(0, cache.ResumesBefore(2));

		cache.ResumeNext();
		cache.ResumeNext();

		Assert.True(await AnsweredAsync(a));
		Assert.True(await AnsweredAsync(b));
	}

	// A failure with nobody queued is invisible: the entry is retired and the next caller rents a fresh lock. Only a
	// caller already waiting on that lock shows whether it was released.
	[Fact]
	public async Task TryRemoveAsync_TheProtocolThrowsWithACallerQueued_TheLockIsStillReleased()
	{
		var inner = CreateCache();
		await inner.SetAsync(Key, Encoding.UTF8.GetBytes("value"), TestContext.Current.CancellationToken);
		var cache = new ParkOnValueRead(inner, Key)
		{
			AfterResume = resumed =>
			{
				if (resumed == 1) throw new InvalidOperationException("the store failed mid-redemption");
			},
		};

		// The first caller holds the lock and parks inside the guarded section.
		var failing = cache.TryRemoveAsync(Key, cancellationToken: TestContext.Current.CancellationToken);
		await cache.WaitUntilEnteredAsync(1);

		// The second queues on the same lock, so the entry cannot be retired out from under it.
		var queued = cache.TryRemoveAsync(Key, cancellationToken: TestContext.Current.CancellationToken);
		Assert.False(await cache.EnteredWithinWindowAsync(2));

		// Resume the first, which now fails inside the section.
		cache.ResumeNext();
		await ThrewAsync<InvalidOperationException>(failing);

		// The queued caller must get in. Bounded, because without the release it would wait forever and a
		// hanging test says nothing.
		await cache.WaitUntilEnteredAsync(2);
		Assert.True(
			cache.ResumesBefore(2) >= 1,
			$"caller 2 entered after {cache.ResumesBefore(2)} releases, so it was never held out");
		cache.ResumeNext();

		var finished = await Task.WhenAny(
			queued, Task.Delay(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken));

		Assert.True(ReferenceEquals(finished, queued), "the lock was not released after the failure");
		Assert.True(await AnsweredAsync(queued));
		Assert.Null(await inner.GetAsync(Key, TestContext.Current.CancellationToken));
	}

	// A canceled waiter never acquired the lock: releasing it would raise the semaphore's count and let the next two
	// callers in together.
	[Fact]
	public async Task TryRemoveAsync_CancelledWhileWaiting_LeavesTheLockUsable()
	{
		var inner = CreateCache();
		await inner.SetAsync(Key, Encoding.UTF8.GetBytes("value"), TestContext.Current.CancellationToken);
		var cache = new ParkOnValueRead(inner, Key);

		var holder = cache.TryRemoveAsync(Key, cancellationToken: TestContext.Current.CancellationToken);
		await cache.WaitUntilEnteredAsync(1);

		using var cancelled = new CancellationTokenSource();
		var waiter = cache.TryRemoveAsync(Key, cancellationToken: cancelled.Token);
		await cancelled.CancelAsync();
		await ThrewAsync<OperationCanceledException>(waiter);

		cache.ResumeNext();
		Assert.True(await AnsweredAsync(holder));

		// The same arrangement again must still serialize. Entries are counted cumulatively, so a is the second and b
		// the third; the canceled waiter never got in.
		await inner.SetAsync(Key, Encoding.UTF8.GetBytes("again"), TestContext.Current.CancellationToken);

		var a = cache.TryRemoveAsync(Key, cancellationToken: TestContext.Current.CancellationToken);
		await cache.WaitUntilEnteredAsync(2);

		// EXACTLY one, the holder's release: a started after the holder answered, so nothing held it out, and a
		// threshold would pass whatever the gate did.
		Assert.Equal(1, cache.ResumesBefore(2));

		var b = cache.TryRemoveAsync(Key, cancellationToken: TestContext.Current.CancellationToken);
		Assert.False(await cache.EnteredWithinWindowAsync(3));

		cache.ResumeNext();
		Assert.True(await AnsweredAsync(a));
		await cache.WaitUntilEnteredAsync(3);

		// b is the one held out, and it got in after BOTH releases - the holder's and a's. Two is the
		// fact; a threshold of one would still pass if b had slipped in beside a.
		Assert.Equal(2, cache.ResumesBefore(3));
		cache.ResumeNext();
		Assert.False(await AnsweredAsync(b));
	}

	// Measured by where the read happens: a read outside the gate parks at once beside the holder's, so the store
	// sees two parked reads instead of one.
	[Fact]
	public async Task TryGetAndRemoveAsync_ReadsInsideTheSerializedSection()
	{
		var inner = CreateCache();
		await inner.SetAsync(Key, Encoding.UTF8.GetBytes("value"), TestContext.Current.CancellationToken);
		var cache = new ParkOnValueRead(inner, Key);

		// The holder parks at its protocol read, inside the gate.
		var holder = cache.TryRemoveAsync(Key, cancellationToken: TestContext.Current.CancellationToken);
		await cache.WaitUntilEnteredAsync(1);

		// One, not two: the taker has not read anything, because it is waiting for the gate the holder has.
		var taker = cache.TryGetAndRemoveAsync(Key, cancellationToken: TestContext.Current.CancellationToken);
		Assert.False(await cache.EnteredWithinWindowAsync(2));

		cache.ResumeNext();
		Assert.True(await AnsweredAsync(holder));

		// And it does read, once it is in. One park rather than two: the holder took the value, so the read
		// finds nothing and the removal protocol - which would have read again - is never reached.
		await cache.WaitUntilEnteredAsync(2);
		Assert.True(
			cache.ResumesBefore(2) >= 1,
			$"caller 2 entered after {cache.ResumesBefore(2)} releases, so it was never held out");
		cache.ResumeNext();

		var taken = await Task.WhenAny(
			taker, Task.Delay(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken));
		Assert.True(ReferenceEquals(taken, taker), "the taker never answered");

		// The holder took the value, so there is nothing left for the taker: null is the right answer, and
		// the row is about WHERE it looked rather than what it found.
		Assert.Null(await taker);
	}

	// The protocol's lock keys are deliberately not gated: parking those would suspend a caller where the property
	// under test says nothing.
	private sealed class ParkOnValueRead(IDistributedCache inner, params string[] gatedKeys) : IDistributedCache
	{
		// Generous: a passing run completes on the signal and never spends it, and a tighter bound turns a busy shared
		// runner red.
		private static readonly TimeSpan ParkTimeout = TimeSpan.FromSeconds(30);

		// Short, because every passing run spends it: it fails early and is not the proof, ResumesBefore is.
		private static readonly TimeSpan SettleWindow = TimeSpan.FromMilliseconds(250);

		private readonly HashSet<string> _gated = [..gatedKeys];
		private readonly Queue<TaskCompletionSource> _parked = new();
		private readonly List<(int Entered, TaskCompletionSource Reached)> _watchers = [];
		private readonly Lock _sync = new();
		private int _resumedReads;

		// MONOTONIC, unlike the parked queue's depth, and counts ENTRIES, not callers: a take-once over a present
		// value reads the gated key twice.
		private int _entered;

		// The resume count at each entry lets a row assert ORDER without asserting time: a read hoisted out of the
		// gate records an entry at zero resumes.
		private int _resumes;

		private readonly List<int> _resumesAtEntry = [];

		// Runs inside the guarded section, before the value is fetched, with the one-based count of resumed reads.
		public Action<int>? AfterResume { get; init; }

		// A signal, not Task.Yield spins, which a busy pool exhausts before the awaited caller runs. A timeout does
		// not by itself blame the harness: a broken gate produces it too.
		public Task WaitUntilEnteredAsync(int callers)
		{
			TaskCompletionSource reached;
			lock (_sync)
			{
				if (_entered >= callers) return Task.CompletedTask;

				reached = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
				_watchers.Add((callers, reached));
			}

			return reached.Task.WaitAsync(ParkTimeout);
		}

		// Says a caller did not enter within SettleWindow, never that it could not: the order of entry is what
		// ResumesBefore asserts.
		public async Task<bool> EnteredWithinWindowAsync(int callers)
		{
			try
			{
				await WaitUntilEnteredAsync(callers).WaitAsync(SettleWindow);
				return true;
			}
			catch (TimeoutException)
			{
				// A registration left behind faults unobserved later, and a later assertion on the same count could
				// complete off it.
				lock (_sync) _watchers.RemoveAll(w => w.Entered == callers);
				return false;
			}
		}

		public void ResumeNext()
		{
			TaskCompletionSource gate;
			lock (_sync)
			{
				gate = _parked.Dequeue();
				_resumes++;
			}

			gate.SetResult();
		}

		// Zero says the entry-th caller got in without waiting for anybody.
		public int ResumesBefore(int entry)
		{
			lock (_sync) return _resumesAtEntry[entry - 1];
		}

		public async Task<byte[]?> GetAsync(string key, CancellationToken token = default)
		{
			if (_gated.Contains(key))
			{
				var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

				// Chosen under the lock that enqueues, so a waiter registering concurrently sees the new count or is in
				// this list, never neither.
				List<TaskCompletionSource> reached;
				lock (_sync)
				{
					_parked.Enqueue(gate);
					_entered++;
					_resumesAtEntry.Add(_resumes);
					reached = [.._watchers.Where(w => w.Entered <= _entered).Select(w => w.Reached)];
					_watchers.RemoveAll(w => w.Entered <= _entered);
				}

				foreach (var watcher in reached) watcher.SetResult();

				await gate.Task;

				AfterResume?.Invoke(Interlocked.Increment(ref _resumedReads));
			}

			return await inner.GetAsync(key, token);
		}

		public Task SetAsync(
			string key, byte[] value, DistributedCacheEntryOptions options, CancellationToken token = default)
			=> inner.SetAsync(key, value, options, token);

		public Task RemoveAsync(string key, CancellationToken token = default)
			=> inner.RemoveAsync(key, token);

		public Task RefreshAsync(string key, CancellationToken token = default)
			=> inner.RefreshAsync(key, token);

		public byte[]? Get(string key) => inner.Get(key);

		public void Set(string key, byte[] value, DistributedCacheEntryOptions options)
			=> inner.Set(key, value, options);

		public void Remove(string key) => inner.Remove(key);

		public void Refresh(string key) => inner.Refresh(key);
	}
}
