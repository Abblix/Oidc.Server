// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Linq;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.SecureHttpFetch;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Abblix.Utils;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.SecureHttpFetch;

public class CachingSecureHttpFetcherDecoratorTests
{
    private static readonly Uri KeySetUri = new("https://issuer.example.com/.well-known/jwks.json");

    private static Mock<ISecureHttpFetcher> FetcherHoldingNoCopy()
    {
        var fetcher = new Mock<ISecureHttpFetcher>(MockBehavior.Strict);
        fetcher
            .Setup(f => f.FetchAsync<string>(It.IsAny<Uri>(), true))
            .Returns((Uri uri, bool _) => fetcher.Object.FetchAsync<string>(uri));
        return fetcher;
    }

    private static (CachingSecureHttpFetcherDecorator Decorator, Mock<ISecureHttpFetcher> Inner) Create(
        TimeSpan cacheDuration,
        TimeSpan? refetchInterval = null,
        TimeProvider? time = null)
    {
        var inner = FetcherHoldingNoCopy();
        time ??= new FakeTimeProvider();
        var cache = new MemoryCache(new MemoryCacheOptions { Clock = new StoreClock(time) });
        var options = new Mock<IOptionsMonitor<SecureHttpFetchOptions>>();
        options
            .Setup(monitor => monitor.CurrentValue)
            .Returns(new SecureHttpFetchOptions { RefetchInterval = refetchInterval ?? TimeSpan.FromMinutes(1) });
        var fetches = new CoalescingLoader<string, object>(time);
        return (new CachingSecureHttpFetcherDecorator(inner.Object, cache, cacheDuration, options.Object, fetches), inner);
    }

    [Fact]
    public async Task SecondFetchOfTheSameUri_DoesNotReachTheInnerFetcher()
    {
        var (decorator, inner) = Create(TimeSpan.FromHours(1));
        inner
            .Setup(f => f.FetchAsync<string>(KeySetUri))
            .ReturnsAsync((Result<string, OidcError>)("key-set"));

        await decorator.FetchAsync<string>(KeySetUri);
        await decorator.FetchAsync<string>(KeySetUri);

        inner.Verify(f => f.FetchAsync<string>(KeySetUri), Times.Once);
    }

    [Fact]
    public async Task ZeroCacheDuration_ReachesTheInnerFetcherEveryTime()
    {
        var (decorator, inner) = Create(TimeSpan.Zero);
        inner
            .Setup(f => f.FetchAsync<string>(KeySetUri))
            .ReturnsAsync((Result<string, OidcError>)("key-set"));

        await decorator.FetchAsync<string>(KeySetUri);
        await decorator.FetchAsync<string>(KeySetUri);

        inner.Verify(f => f.FetchAsync<string>(KeySetUri), Times.Exactly(2));
    }

    [Fact]
    public async Task FailedFetch_IsHeldForTheRefetchInterval_AndTriedAgainAfterIt()
    {
        var time = new FakeTimeProvider();
        var (decorator, inner) = Create(TimeSpan.FromHours(1), refetchInterval: TimeSpan.FromMinutes(1), time: time);
        inner
            .Setup(f => f.FetchAsync<string>(KeySetUri))
            .ReturnsAsync(new OidcError(ErrorCodes.ServerError, "unreachable"));

        await decorator.FetchAsync<string>(KeySetUri);
        var held = await decorator.FetchAsync<string>(KeySetUri);
        Assert.True(held.TryGetFailure(out _));
        inner.Verify(f => f.FetchAsync<string>(KeySetUri), Times.Once);

        time.Advance(TimeSpan.FromMinutes(1));
        await decorator.FetchAsync<string>(KeySetUri);
        inner.Verify(f => f.FetchAsync<string>(KeySetUri), Times.Exactly(2));
    }

    [Fact]
    public async Task ConcurrentFetches_OfADocumentNotHeld_AwaitTheSameFetch()
    {
        var (decorator, inner) = Create(TimeSpan.FromHours(1));
        var pending = new TaskCompletionSource<Result<string, OidcError>>();
        inner.Setup(f => f.FetchAsync<string>(KeySetUri)).Returns(pending.Task);

        // Every request has asked before the URI answers, so neither the cache nor the hold can answer for the sharing
        var fetches = Enumerable.Range(0, 32)
            .Select(_ => decorator.FetchAsync<string>(KeySetUri))
            .ToArray();
        pending.SetResult("key-set");

        foreach (var fetch in await Task.WhenAll(fetches))
            Assert.Equal("key-set", fetch.GetSuccess());
        inner.Verify(f => f.FetchAsync<string>(KeySetUri), Times.Once);
    }

    [Fact]
    public async Task AFailureHeldForOneConsumer_DoesNotAnswerAConsumerThatHoldsNothing()
    {
        var time = new FakeTimeProvider();
        var inner = FetcherHoldingNoCopy();
        inner
            .Setup(f => f.FetchAsync<string>(KeySetUri))
            .ReturnsAsync(new OidcError(ErrorCodes.ServerError, "unreachable"));
        var cache = new MemoryCache(new MemoryCacheOptions { Clock = new StoreClock(time) });
        var options = new Mock<IOptionsMonitor<SecureHttpFetchOptions>>();
        options.Setup(monitor => monitor.CurrentValue).Returns(new SecureHttpFetchOptions());
        var fetches = new CoalescingLoader<string, object>(time);
        var caching = new CachingSecureHttpFetcherDecorator(inner.Object, cache, TimeSpan.FromHours(1), options.Object, fetches);
        var uncached = new CachingSecureHttpFetcherDecorator(inner.Object, cache, TimeSpan.Zero, options.Object, fetches);

        await caching.FetchAsync<string>(KeySetUri);
        await uncached.FetchAsync<string>(KeySetUri);

        inner.Verify(f => f.FetchAsync<string>(KeySetUri), Times.Exactly(2));
    }

    [Fact]
    public async Task Refetch_ReplacesTheCopyHeld()
    {
        var (decorator, inner) = Create(TimeSpan.FromHours(1));
        inner
            .SetupSequence(f => f.FetchAsync<string>(KeySetUri))
            .ReturnsAsync((Result<string, OidcError>)"old-set")
            .ReturnsAsync((Result<string, OidcError>)"new-set");

        await decorator.FetchAsync<string>(KeySetUri);
        var refetched = await decorator.FetchAsync<string>(KeySetUri, refetch: true);
        var after = await decorator.FetchAsync<string>(KeySetUri);

        Assert.Equal("new-set", refetched.GetSuccess());
        Assert.Equal("new-set", after.GetSuccess());
        inner.Verify(f => f.FetchAsync<string>(KeySetUri), Times.Exactly(2));
        inner.Verify(f => f.FetchAsync<string>(KeySetUri, true), Times.Once);
    }

    // Anyone able to send a token can force a refetch with a made-up kid, hence the limit.
    [Fact]
    public async Task RefetchesWithinTheInterval_ReachTheUriOnce()
    {
        var (decorator, inner) = Create(TimeSpan.FromHours(1), refetchInterval: TimeSpan.FromHours(1));
        inner
            .Setup(f => f.FetchAsync<string>(KeySetUri))
            .ReturnsAsync((Result<string, OidcError>)"key-set");

        for (var attempt = 0; attempt < 5; attempt++)
            await decorator.FetchAsync<string>(KeySetUri, refetch: true);

        inner.Verify(f => f.FetchAsync<string>(KeySetUri), Times.Once);
    }

    [Fact]
    public async Task ConcurrentRefetches_AwaitTheSameFetch()
    {
        var (decorator, inner) = Create(TimeSpan.FromHours(1));
        var pending = new TaskCompletionSource<Result<string, OidcError>>();
        inner.Setup(f => f.FetchAsync<string>(KeySetUri)).Returns(pending.Task);

        var refetches = Enumerable.Range(0, 32)
            .Select(_ => Task.Run(() => decorator.FetchAsync<string>(KeySetUri, refetch: true)))
            .ToArray();
        pending.SetResult("new-set");

        foreach (var refetch in await Task.WhenAll(refetches))
            Assert.Equal("new-set", refetch.GetSuccess());
        inner.Verify(f => f.FetchAsync<string>(KeySetUri), Times.Once);
    }

    [Fact]
    public async Task ARefetchAfterTheInterval_ReachesTheUriAgain()
    {
        var time = new FakeTimeProvider();
        var (decorator, inner) = Create(TimeSpan.FromHours(1), refetchInterval: TimeSpan.FromMinutes(1), time: time);
        inner
            .Setup(f => f.FetchAsync<string>(KeySetUri))
            .ReturnsAsync((Result<string, OidcError>)"key-set");

        await decorator.FetchAsync<string>(KeySetUri, refetch: true);
        time.Advance(TimeSpan.FromMinutes(1) + TimeSpan.FromSeconds(1));
        await decorator.FetchAsync<string>(KeySetUri, refetch: true);

        inner.Verify(f => f.FetchAsync<string>(KeySetUri), Times.Exactly(2));
    }

    // Held longer, a refetch would serve a set older than the copy, where a removed key would verify again.
    [Fact]
    public async Task ARefetch_IsHeldNoLongerThanTheCopy()
    {
        var time = new FakeTimeProvider();
        var (decorator, inner) = Create(TimeSpan.FromSeconds(10), refetchInterval: TimeSpan.FromMinutes(1), time: time);
        inner
            .SetupSequence(f => f.FetchAsync<string>(KeySetUri))
            .ReturnsAsync((Result<string, OidcError>)"old-set")
            .ReturnsAsync((Result<string, OidcError>)"new-set");

        await decorator.FetchAsync<string>(KeySetUri, refetch: true);
        time.Advance(TimeSpan.FromSeconds(11));
        var refetched = await decorator.FetchAsync<string>(KeySetUri, refetch: true);

        Assert.Equal("new-set", refetched.GetSuccess());
    }

    [Fact]
    public async Task ZeroCacheDuration_HoldsNoRefetch()
    {
        var (decorator, inner) = Create(TimeSpan.Zero);
        inner
            .Setup(f => f.FetchAsync<string>(KeySetUri))
            .ReturnsAsync((Result<string, OidcError>)"key-set");

        await decorator.FetchAsync<string>(KeySetUri, refetch: true);
        await decorator.FetchAsync<string>(KeySetUri, refetch: true);

        inner.Verify(f => f.FetchAsync<string>(KeySetUri), Times.Exactly(2));
    }

    [Fact]
    public async Task FailedRefetchWithNoCopy_ReturnsTheFailure()
    {
        var (decorator, inner) = Create(TimeSpan.FromHours(1));
        inner
            .Setup(f => f.FetchAsync<string>(KeySetUri))
            .ReturnsAsync(new OidcError(ErrorCodes.ServerError, "unreachable"));

        var refetched = await decorator.FetchAsync<string>(KeySetUri, refetch: true);

        Assert.True(refetched.TryGetFailure(out _));
    }

    // Otherwise asking for a refetch while the URI is briefly down would cost the signer its keys.
    [Fact]
    public async Task FailedRefetch_KeepsTheCopyThatWorked()
    {
        var (decorator, inner) = Create(TimeSpan.FromHours(1));
        inner
            .SetupSequence(f => f.FetchAsync<string>(KeySetUri))
            .ReturnsAsync((Result<string, OidcError>)"key-set")
            .ReturnsAsync(new OidcError(ErrorCodes.ServerError, "unreachable"));

        await decorator.FetchAsync<string>(KeySetUri);
        var refetched = await decorator.FetchAsync<string>(KeySetUri, refetch: true);
        var after = await decorator.FetchAsync<string>(KeySetUri);

        Assert.Equal("key-set", refetched.GetSuccess());
        Assert.Equal("key-set", after.GetSuccess());
        inner.Verify(f => f.FetchAsync<string>(KeySetUri), Times.Exactly(2));
    }

    [Fact]
    public async Task AFailedRefetch_ServesTheCopyHeldWhenItIsAsked()
    {
        var time = new FakeTimeProvider();
        var (decorator, inner) = Create(TimeSpan.FromHours(1), refetchInterval: TimeSpan.FromMinutes(1), time: time);
        inner
            .SetupSequence(f => f.FetchAsync<string>(KeySetUri))
            .ReturnsAsync((Result<string, OidcError>)"old-set")
            .ReturnsAsync(new OidcError(ErrorCodes.ServerError, "unreachable"))
            .ReturnsAsync((Result<string, OidcError>)"new-set");

        await decorator.FetchAsync<string>(KeySetUri);
        time.Advance(TimeSpan.FromMinutes(59.5));
        Assert.Equal("old-set", (await decorator.FetchAsync<string>(KeySetUri, refetch: true)).GetSuccess());

        // The old copy expires while the failed refetch is still held
        time.Advance(TimeSpan.FromSeconds(40));
        Assert.True((await decorator.FetchAsync<string>(KeySetUri, refetch: true)).TryGetFailure(out _));
        await decorator.FetchAsync<string>(KeySetUri);
        var refetched = await decorator.FetchAsync<string>(KeySetUri, refetch: true);

        Assert.Equal("new-set", refetched.GetSuccess());
        inner.Verify(f => f.FetchAsync<string>(KeySetUri), Times.Exactly(3));
    }

    [Fact]
    public async Task ZeroRefetchInterval_ReachesTheUriOnEveryRefetch()
    {
        var (decorator, inner) = Create(TimeSpan.FromHours(1), refetchInterval: TimeSpan.Zero);
        inner
            .Setup(f => f.FetchAsync<string>(KeySetUri))
            .ReturnsAsync((Result<string, OidcError>)"key-set");

        await decorator.FetchAsync<string>(KeySetUri, refetch: true);
        await decorator.FetchAsync<string>(KeySetUri, refetch: true);

        inner.Verify(f => f.FetchAsync<string>(KeySetUri), Times.Exactly(2));
    }

    // A host may construct the decorator without either, one per scope over the cache it keeps.
    [Fact]
    public async Task ConstructedWithoutOptionsOrLoader_RefetchesReachTheUriOnceWithinTheDefaultInterval()
    {
        var inner = FetcherHoldingNoCopy();
        inner
            .Setup(f => f.FetchAsync<string>(KeySetUri))
            .ReturnsAsync((Result<string, OidcError>)"key-set");
        var cache = new MemoryCache(new MemoryCacheOptions());

        for (var scope = 0; scope < 2; scope++)
        {
            await new CachingSecureHttpFetcherDecorator(inner.Object, cache, TimeSpan.FromHours(1))
                .FetchAsync<string>(KeySetUri, refetch: true);
        }

        inner.Verify(f => f.FetchAsync<string>(KeySetUri), Times.Once);
    }

    // A host may put one instance over another in the same cache, each with its own duration.
    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(true, true)]
    public async Task ConstructedOverAnotherInstanceWithoutALoader_FetchesTheUri(bool refetch, bool wrapped)
    {
        var inner = FetcherHoldingNoCopy();
        inner
            .Setup(f => f.FetchAsync<string>(KeySetUri))
            .ReturnsAsync((Result<string, OidcError>)"key-set");
        var cache = new MemoryCache(new MemoryCacheOptions());
        var outer = new CachingSecureHttpFetcherDecorator(
            Wrapped(new CachingSecureHttpFetcherDecorator(inner.Object, cache, TimeSpan.FromHours(1)), wrapped),
            cache,
            TimeSpan.FromMinutes(5));

        var fetched = await outer.FetchAsync<string>(KeySetUri, refetch);

        Assert.True(fetched.TryGetSuccess(out var keySet));
        Assert.Equal("key-set", keySet);
        inner.Verify(f => f.FetchAsync<string>(KeySetUri), Times.Once);
    }

    [Fact]
    public async Task ARefetchOverAnotherInstance_ReachesTheUri()
    {
        var inner = FetcherHoldingNoCopy();
        inner
            .SetupSequence(f => f.FetchAsync<string>(KeySetUri))
            .ReturnsAsync((Result<string, OidcError>)"old-set")
            .ReturnsAsync((Result<string, OidcError>)"new-set");
        var cache = new MemoryCache(new MemoryCacheOptions());
        var outer = new CachingSecureHttpFetcherDecorator(
            new CachingSecureHttpFetcherDecorator(inner.Object, cache, TimeSpan.FromHours(1)), cache, TimeSpan.FromHours(1));

        await outer.FetchAsync<string>(KeySetUri);

        Assert.Equal("new-set", (await outer.FetchAsync<string>(KeySetUri, refetch: true)).GetSuccess());
    }

    // A fetcher below answers a refetch with the copy when it has no refetch or when that failed, so the copy expires
    // when it would have.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ARefetchAnsweredFromTheCopy_LeavesItToItsExpiry(bool wrapped)
    {
        var time = new FakeTimeProvider();
        var cache = new MemoryCache(new MemoryCacheOptions { Clock = new StoreClock(time) });
        var inner = FetcherHoldingNoCopy();
        var fetches = inner
            .SetupSequence(f => f.FetchAsync<string>(KeySetUri))
            .ReturnsAsync((Result<string, OidcError>)"old-set");
        if (!wrapped)
            fetches = fetches.ReturnsAsync(new OidcError(ErrorCodes.ServerError, "unreachable"));
        fetches.ReturnsAsync((Result<string, OidcError>)"new-set");
        var outer = Over(Wrapped(Over(inner.Object), wrapped));

        await outer.FetchAsync<string>(KeySetUri);
        time.Advance(TimeSpan.FromMinutes(59));
        await outer.FetchAsync<string>(KeySetUri, refetch: true);
        time.Advance(TimeSpan.FromMinutes(2));

        Assert.Equal("new-set", (await outer.FetchAsync<string>(KeySetUri)).GetSuccess());
        return;

        CachingSecureHttpFetcherDecorator Over(ISecureHttpFetcher below) => new(
            below, cache, TimeSpan.FromHours(1), fetches: new CoalescingLoader<string, object>(time));
    }

    private static ISecureHttpFetcher Wrapped(ISecureHttpFetcher fetcher, bool wrapped)
        => wrapped ? new HostsOwnFetcher(fetcher) : fetcher;

    private sealed class HostsOwnFetcher(ISecureHttpFetcher next) : ISecureHttpFetcher
    {
        public Task<Result<T, OidcError>> FetchAsync<T>(Uri uri) => next.FetchAsync<T>(uri);
    }
}
