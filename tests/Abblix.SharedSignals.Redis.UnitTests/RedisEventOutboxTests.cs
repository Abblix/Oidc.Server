// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.SharedSignals.Transmitter;
using Abblix.Tests.Shared;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using StackExchange.Redis;
using Xunit;

namespace Abblix.SharedSignals.Redis.UnitTests;

// A REAL Redis server, because the point of this outbox is server-side atomicity: mutations from
// independent instances must compose.
public sealed class RedisEventOutboxTests(RedisFixture redis)
{
    // Every test shares one server, so each gets its own stream namespace.
    private static string NewStreamId() => $"s-{Guid.NewGuid():N}";

    private const string ReceiverId = "receiver-a";

    private static readonly RedisOutboxOptions Options = new();

    private RedisEventOutbox NewOutbox() => new(redis.Connection, Options);

    // Spelled out rather than taken from the implementation, which would pin nothing; the key shape must
    // hold across a rolling deploy.
    private static string StoredKeyOf(string streamId, string suffix, string receiverId = ReceiverId)
        => "Abblix.SharedSignals:RedisEventOutbox:"
           + $"{{{Uri.EscapeDataString(receiverId)}:{Uri.EscapeDataString(streamId)}}}:{suffix}";

    [Fact]
    public async Task Enqueue_KeepsOrder_AndPendingHonorsTheLimit()
    {
        var outbox = NewOutbox();
        var streamId = NewStreamId();

        await outbox.EnqueueAsync(ReceiverId, streamId, new OutboxItem("jti-1", "a.a.a"), TestContext.Current.CancellationToken);
        await outbox.EnqueueAsync(ReceiverId, streamId, new OutboxItem("jti-2", "b.b.b"), TestContext.Current.CancellationToken);
        await outbox.EnqueueAsync(ReceiverId, streamId, new OutboxItem("jti-3", "c.c.c"), TestContext.Current.CancellationToken);

        Assert.Equal(
            ["jti-1", "jti-2"],
            (await outbox.PendingAsync(ReceiverId, streamId, 2, TestContext.Current.CancellationToken))
            .Select(item => item.JwtId));
        Assert.Equal(3, (await outbox.PendingAsync(ReceiverId, streamId, null, TestContext.Current.CancellationToken)).Count);
        Assert.Empty(await outbox.PendingAsync(ReceiverId, streamId, 0, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Acknowledge_RemovesByName_AndClearDropsTheStream()
    {
        var outbox = NewOutbox();
        var streamId = NewStreamId();

        await outbox.EnqueueAsync(ReceiverId, streamId, new OutboxItem("jti-1", "a.a.a"), TestContext.Current.CancellationToken);
        await outbox.EnqueueAsync(
            ReceiverId, streamId,
            new OutboxItem("jti-2", "b.b.b", IsStatusAnnouncement: true),
            TestContext.Current.CancellationToken);

        await outbox.AcknowledgeAsync(ReceiverId, streamId, ["jti-1"], TestContext.Current.CancellationToken);

        var remaining = Assert.Single(
            await outbox.PendingAsync(ReceiverId, streamId, null, TestContext.Current.CancellationToken));
        Assert.Equal("jti-2", remaining.JwtId);
        // The announcement flag is part of the item, and delivery filtering depends on it
        // surviving the round trip.
        Assert.True(remaining.IsStatusAnnouncement);

        await outbox.ClearAsync(ReceiverId, streamId, TestContext.Current.CancellationToken);
        Assert.Empty(await outbox.PendingAsync(ReceiverId, streamId, null, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task ConcurrentInstances_ComposeInsteadOfOverwriting()
    {
        // TWO CONNECTIONS, not two objects over one: the client holds the physical connection for a whole
        // transaction, so over one multiplexer the replicas' commands never interleave at the server.
        await using var secondConnection = redis.CreateConnection();
        var first = NewOutbox();
        var second = new RedisEventOutbox(secondConnection, Options);
        var streamId = NewStreamId();

        async Task EnqueueAsync(RedisEventOutbox outbox, string jwtId, string compactToken)
            => await outbox.EnqueueAsync(
                ReceiverId, streamId, new OutboxItem(jwtId, compactToken), TestContext.Current.CancellationToken);

        async Task AcknowledgeAsync(RedisEventOutbox outbox, string ownPrefix)
            => await outbox.AcknowledgeAsync(
                ReceiverId, streamId,
                [.. Enumerable.Range(0, 50).Select(i => $"{ownPrefix}-{i}")],
                TestContext.Current.CancellationToken);

        await Task.WhenAll(
            Enumerable.Range(0, 50).Select(i => EnqueueAsync(first, $"a-{i}", "a.a.a"))
            .Concat(Enumerable.Range(0, 50).Select(i => EnqueueAsync(second, $"b-{i}", "b.b.b"))));

        var pending = await first.PendingAsync(ReceiverId, streamId, null, TestContext.Current.CancellationToken);
        Assert.Equal(100, pending.Count);
        Assert.Equal(100, pending.Select(item => item.JwtId).Distinct().Count());

        // Concurrent acknowledgements from both instances: each removes exactly its own half.
        await Task.WhenAll(AcknowledgeAsync(first, "a"), AcknowledgeAsync(second, "b"));

        Assert.Empty(await first.PendingAsync(ReceiverId, streamId, null, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task AddSharedSignalsRedisOutbox_WinsOverTheRoleRegistration_AndWiresAWorkingOutbox()
    {
        // The host's choice must win in ANY order. The stand-in registers with TryAdd as the ROLE does: with
        // AddSingleton the later call simply wins.
        var services = new ServiceCollection();
        services.AddSingleton<IConnectionMultiplexer>(redis.Connection);
        services.TryAddSingleton<IEventOutbox, NeverCalledOutbox>();
        services.AddSharedSignalsRedisOutbox();

        var reversed = new ServiceCollection();
        reversed.AddSingleton<IConnectionMultiplexer>(redis.Connection);
        reversed.AddSharedSignalsRedisOutbox();
        reversed.TryAddSingleton<IEventOutbox, NeverCalledOutbox>();
        await using (var reversedProvider = reversed.BuildServiceProvider())
        {
            Assert.IsType<RedisEventOutbox>(reversedProvider.GetRequiredService<IEventOutbox>());
        }

        await using var provider = services.BuildServiceProvider();
        var outbox = Assert.IsType<RedisEventOutbox>(provider.GetRequiredService<IEventOutbox>());

        var streamId = NewStreamId();
        await outbox.EnqueueAsync(
            ReceiverId, streamId, new OutboxItem("jti-di", "x.y.z"), TestContext.Current.CancellationToken);
        Assert.Equal(
            "jti-di",
            Assert.Single(await outbox.PendingAsync(ReceiverId, streamId, null, TestContext.Current.CancellationToken)).JwtId);
    }

    // Redis has no rollback, and MULTI/EXEC reports a failed command only inside the EXEC reply: a caller
    // discarding the per-command tasks is told "true".
    [Fact]
    public async Task AFailedCommand_ReachesTheCaller()
    {
        var ct = TestContext.Current.CancellationToken;
        var outbox = NewOutbox();
        var streamId = NewStreamId();

        // The queue key holds a string, so the append against it cannot succeed.
        await redis.Connection.GetDatabase().StringSetAsync(
            StoredKeyOf(streamId, "queue"), "not a list");

        await Assert.ThrowsAsync<RedisServerException>(
            () => outbox.EnqueueAsync(ReceiverId, streamId, new OutboxItem("jti-1", "a.a.a"), ct));
    }

    // This read IS the delivery pass, so throwing would wedge the stream. The second row parses yet lacks a
    // jti, so it could be served and never acknowledged.
    [Theory]
    [InlineData("this is not json")]
    [InlineData("""{"token":"a.a.a"}""")]
    public async Task AnUnreadableItem_DoesNotWedgeTheStream(string planted)
    {
        var ct = TestContext.Current.CancellationToken;
        var outbox = NewOutbox();
        var streamId = NewStreamId();
        var itemsKey = StoredKeyOf(streamId, "items");

        await outbox.EnqueueAsync(ReceiverId, streamId, new OutboxItem("jti-1", "a.a.a"), ct);
        await outbox.EnqueueAsync(ReceiverId, streamId, new OutboxItem("jti-broken", "b.b.b"), ct);
        await outbox.EnqueueAsync(ReceiverId, streamId, new OutboxItem("jti-3", "c.c.c"), ct);
        await redis.Connection.GetDatabase().HashSetAsync(itemsKey, "jti-broken", planted);

        var pending = await outbox.PendingAsync(ReceiverId, streamId, null, ct);
        Assert.Equal(["jti-1", "jti-3"], pending.Select(item => item.JwtId));

        // The broken item is removed, not skipped forever.
        Assert.Equal(2, (await outbox.PendingAsync(ReceiverId, streamId, null, ct)).Count);
        Assert.Equal(
            2,
            await redis.Connection.GetDatabase().ListLengthAsync(
                StoredKeyOf(streamId, "queue")));
    }

    // Without an expiry the queues of departed receivers accumulate forever.
    [Fact]
    public async Task AQueue_ExpiresWithoutNewEvents_AndTheClockRestarts()
    {
        var ct = TestContext.Current.CancellationToken;
        var outbox = new RedisEventOutbox(
            redis.Connection, new RedisOutboxOptions { Retention = TimeSpan.FromHours(1) });
        var streamId = NewStreamId();
        var queueKey = (RedisKey)StoredKeyOf(streamId, "queue");
        var itemsKey = (RedisKey)StoredKeyOf(streamId, "items");

        await outbox.EnqueueAsync(ReceiverId, streamId, new OutboxItem("jti-1", "a.a.a"), ct);

        var database = redis.Connection.GetDatabase();
        Assert.NotNull(await database.KeyTimeToLiveAsync(queueKey));
        Assert.NotNull(await database.KeyTimeToLiveAsync(itemsKey));

        // Wind it down, then enqueue again: the expiry measures inactivity, so a stream still
        // receiving events must never reach it.
        await database.KeyExpireAsync(queueKey, TimeSpan.FromSeconds(5));
        await outbox.EnqueueAsync(ReceiverId, streamId, new OutboxItem("jti-2", "b.b.b"), ct);

        Assert.True(await database.KeyTimeToLiveAsync(queueKey) > TimeSpan.FromMinutes(30));
    }

    // A plain append would list the identifier twice over one payload. The dispatcher mints fresh ids, but
    // the interface is public.
    [Fact]
    public async Task ARepeatedIdentifier_UpdatesRatherThanDuplicates()
    {
        var ct = TestContext.Current.CancellationToken;
        var outbox = NewOutbox();
        var streamId = NewStreamId();

        await outbox.EnqueueAsync(ReceiverId, streamId, new OutboxItem("same", "first"), ct);
        await outbox.EnqueueAsync(ReceiverId, streamId, new OutboxItem("same", "second"), ct);

        var item = Assert.Single(await outbox.PendingAsync(ReceiverId, streamId, null, ct));
        Assert.Equal("second", item.CompactToken);

        // One acknowledgement is enough, because there is one listing.
        await outbox.AcknowledgeAsync(ReceiverId, streamId, ["same"], ct);
        Assert.Empty(await outbox.PendingAsync(ReceiverId, streamId, null, ct));
    }

    // Ordinary argument checking: escaping already keeps an empty half from colliding with another pair.
    [Theory]
    [InlineData("", "s-1")]
    [InlineData("receiver-a", "")]
    public async Task AnEmptyHalfOfTheKey_IsRefused(string receiverId, string streamId)
    {
        var ct = TestContext.Current.CancellationToken;
        var outbox = NewOutbox();

        await Assert.ThrowsAsync<ArgumentException>(
            () => outbox.EnqueueAsync(receiverId, streamId, new OutboxItem("jti-1", "a.a.a"), ct));
        await Assert.ThrowsAsync<ArgumentException>(() => outbox.PendingAsync(receiverId, streamId, null, ct));
        await Assert.ThrowsAsync<ArgumentException>(
            () => outbox.AcknowledgeAsync(receiverId, streamId, ["jti-1"], ct));
        await Assert.ThrowsAsync<ArgumentException>(() => outbox.ClearAsync(receiverId, streamId, ct));
    }

    // A raw } would end the hash tag early or empty it, and keys on different slots fail under Cluster.
    // The keys are read back from the server: composed here, both sides would move together.
    [Theory]
    [InlineData("}", false)]
    [InlineData("}leading", false)]
    [InlineData("nested{}braces", false)]
    [InlineData("}", true)]
    [InlineData("}leading", true)]
    [InlineData("{leading", true)]
    [InlineData("nested{}braces", true)]
    public async Task AnIdentifierCarryingABrace_IsServedAndKeepsOneHashTag(string prefix, bool onTheReceiver)
    {
        var ct = TestContext.Current.CancellationToken;
        var outbox = NewOutbox();

        // The GUID half is what finds the written keys again without assuming how the brace was spelled.
        var marker = NewStreamId();
        var streamId = onTheReceiver ? marker : prefix + marker;
        var receiverId = onTheReceiver ? prefix + ReceiverId : ReceiverId;

        await outbox.EnqueueAsync(receiverId, streamId, new OutboxItem("jti-1", "a.a.a"), ct);

        Assert.Equal("jti-1", Assert.Single(await outbox.PendingAsync(receiverId, streamId, null, ct)).JwtId);

        var written = redis.Connection.GetServer(redis.Connection.GetEndPoints()[0])
            .Keys(pattern: $"Abblix.SharedSignals:RedisEventOutbox:*{marker}*")
#pragma warning disable S8969 // The compiler does warn here without it (CS8600): a RedisKey converts to a nullable string
            .Select(key => (string)key!)
#pragma warning restore S8969
            .ToArray();

        Assert.Equal(2, written.Length);
        Assert.Equal(TagOf(written[0]), TagOf(written[1]));

        // Non-emptiness is the assertion that matters: an empty tag does not apply, and Redis then
        // hashes the whole key, which puts these two on different slots because they differ by suffix.
        Assert.NotEmpty(TagOf(written[0]));
        Assert.DoesNotContain('}', TagOf(written[0]));
    }

    // Without escaping, receiver "a:b" stream "c" and receiver "a" stream "b:c" compose the same key.
    [Fact]
    public async Task TwoPairsThatJoinAlike_DoNotShareAQueue()
    {
        var ct = TestContext.Current.CancellationToken;
        var outbox = NewOutbox();
        var marker = NewStreamId();

        await outbox.EnqueueAsync($"{marker}a:b", "c", new OutboxItem("for-the-first", "a.a.a"), ct);
        await outbox.EnqueueAsync($"{marker}a", "b:c", new OutboxItem("for-the-second", "b.b.b"), ct);

        Assert.Equal(
            "for-the-first",
            Assert.Single(await outbox.PendingAsync($"{marker}a:b", "c", null, ct)).JwtId);
        Assert.Equal(
            "for-the-second",
            Assert.Single(await outbox.PendingAsync($"{marker}a", "b:c", null, ct)).JwtId);
    }

    // Each implementation composes its own key. A shared queue would let one receiver acknowledge the
    // other's events.
    [Fact]
    public async Task TwoReceiversSharingAStreamName_DoNotShareAQueue()
    {
        var ct = TestContext.Current.CancellationToken;
        var outbox = NewOutbox();
        var streamId = NewStreamId();

        await outbox.EnqueueAsync(ReceiverId, streamId, new OutboxItem("for-a", "a.a.a"), ct);
        await outbox.EnqueueAsync("receiver-b", streamId, new OutboxItem("for-b", "b.b.b"), ct);

        await outbox.AcknowledgeAsync(ReceiverId, streamId, ["for-a"], ct);

        Assert.Empty(await outbox.PendingAsync(ReceiverId, streamId, null, ct));
        Assert.Equal("for-b", Assert.Single(await outbox.PendingAsync("receiver-b", streamId, null, ct)).JwtId);
    }

    // Redis hashes a key by what stands between its first brace and the next.
    private static string TagOf(string key)
        => key[(key.IndexOf('{') + 1)..key.IndexOf('}')];

    // Items outlive a rolling deploy: a C# rename would read them back with null members, not fail, and a
    // null jti can be served and never acknowledged.
    [Fact]
    public async Task TheStoredShape_IsPinned_NotDerivedFromCSharpNames()
    {
        var ct = TestContext.Current.CancellationToken;
        var outbox = NewOutbox();
        var streamId = NewStreamId();

        await outbox.EnqueueAsync(ReceiverId, streamId, new OutboxItem("jti-1", "a.a.a", true), ct);

        var raw = (await redis.Connection.GetDatabase().HashGetAsync(
            StoredKeyOf(streamId, "items"), "jti-1")).ToString();

        Assert.Contains("\"jti\":\"jti-1\"", raw, StringComparison.Ordinal);
        Assert.Contains("\"token\":\"a.a.a\"", raw, StringComparison.Ordinal);
        Assert.Contains("\"is_status_announcement\":true", raw, StringComparison.Ordinal);
    }

    // Reaching this stand-in would mean the Replace semantics broke, so every member throws.
    private sealed class NeverCalledOutbox : IEventOutbox
    {
        public Task EnqueueAsync(
            string receiverId,
            string streamId,
            OutboxItem item,
            CancellationToken cancellationToken = default)
            => throw new NotSupportedException();

        public Task<IReadOnlyList<OutboxItem>> PendingAsync(
            string receiverId,
            string streamId,
            int? maxCount = null,
            CancellationToken cancellationToken = default)
            => throw new NotSupportedException();

        public Task AcknowledgeAsync(
            string receiverId,
            string streamId,
            IReadOnlyCollection<string> jwtIds,
            CancellationToken cancellationToken = default)
            => throw new NotSupportedException();

        public Task ClearAsync(
            string receiverId,
            string streamId,
            CancellationToken cancellationToken = default)
            => throw new NotSupportedException();
    }
}
