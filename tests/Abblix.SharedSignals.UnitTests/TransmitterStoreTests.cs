// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.SharedSignals.Model;
using Abblix.SharedSignals.Model.Delivery;
using Abblix.SharedSignals.Transmitter;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Options;
using Xunit;

namespace Abblix.SharedSignals.UnitTests;

public class TransmitterStoreTests
{
    private static StreamState CreateStream(string receiverId, string streamId) => new()
    {
        ReceiverId = receiverId,
        SubjectsMode = StreamSubjectsMode.None,
        Configuration = new StreamConfiguration
        {
            StreamId = streamId,
            Issuer = "https://tr.example.com",
            Audiences = ["https://receiver.example.com"],
            EventsDelivered = [],
            Delivery = new PollDeliveryMethod(new Uri($"https://tr.example.com/poll/{streamId}")),
        },
    };

    [Fact]
    public async Task Create_RefusesADuplicate_AndFindReadsItBack()
    {
        var store = new InMemoryStreamStore();
        var stream = CreateStream("receiver-a", "s-1");

        Assert.True(await store.TryCreateAsync(stream, TestContext.Current.CancellationToken));
        Assert.False(await store.TryCreateAsync(stream, TestContext.Current.CancellationToken));

        // Read back by value, not by reference: the store stamps a version on what it keeps, so
        // the copy on record is a new instance and the version is the store's to mint.
        var found = await store.FindAsync("receiver-a", "s-1", TestContext.Current.CancellationToken);
        Assert.Equal(stream.StreamId, found!.StreamId);
        Assert.NotNull(found.Version);
        Assert.Null(await store.FindAsync("receiver-b", "s-1", TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task List_IsScopedByReceiver_AndListAllSeesEverything()
    {
        var store = new InMemoryStreamStore();
        await store.TryCreateAsync(CreateStream("receiver-a", "s-1"), TestContext.Current.CancellationToken);
        await store.TryCreateAsync(CreateStream("receiver-a", "s-2"), TestContext.Current.CancellationToken);
        await store.TryCreateAsync(CreateStream("receiver-b", "s-3"), TestContext.Current.CancellationToken);

        Assert.Equal(2, (await store.ListAsync("receiver-a", TestContext.Current.CancellationToken)).Count);
        Assert.Empty(await store.ListAsync("receiver-c", TestContext.Current.CancellationToken));
        Assert.Equal(3, (await store.ListAllAsync(TestContext.Current.CancellationToken)).Count);
    }

    [Fact]
    public async Task Update_ReplacesTheSnapshotItWasReadFrom_AndRefusesEveryOther()
    {
        var store = new InMemoryStreamStore();
        await store.TryCreateAsync(CreateStream("receiver-a", "s-1"), TestContext.Current.CancellationToken);

        var read = await store.FindAsync("receiver-a", "s-1", TestContext.Current.CancellationToken);
        var paused = read! with { Status = StreamStatuses.Paused };
        Assert.True(await store.UpdateAsync(paused, TestContext.Current.CancellationToken));

        var afterwards = await store.FindAsync("receiver-a", "s-1", TestContext.Current.CancellationToken);
        Assert.Equal(StreamStatuses.Paused, afterwards!.Status);

        // The first write is now stale, so a second one built from it is refused rather than silently
        // overwriting what landed in between.
        Assert.False(await store.UpdateAsync(
            read with { Status = StreamStatuses.Disabled }, TestContext.Current.CancellationToken));
        Assert.Equal(
            StreamStatuses.Paused,
            (await store.FindAsync("receiver-a", "s-1", TestContext.Current.CancellationToken))!.Status);

        Assert.False(await store.UpdateAsync(
            CreateStream("receiver-a", "missing"), TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Delete_AnswersWhetherAnythingWasThere()
    {
        var store = new InMemoryStreamStore();
        await store.TryCreateAsync(CreateStream("receiver-a", "s-1"), TestContext.Current.CancellationToken);

        Assert.True(await store.DeleteAsync("receiver-a", "s-1", TestContext.Current.CancellationToken));
        Assert.False(await store.DeleteAsync("receiver-a", "s-1", TestContext.Current.CancellationToken));
        Assert.Null(await store.FindAsync("receiver-a", "s-1", TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Outbox_KeepsEnqueueOrder_AcknowledgesByName_AndClearsWhole()
    {
        var outbox = new InMemoryEventOutbox();
        await outbox.EnqueueAsync("receiver-a", "s-1", new OutboxItem("jti-1", "a.a.a"), TestContext.Current.CancellationToken);
        await outbox.EnqueueAsync("receiver-a", "s-1", new OutboxItem("jti-2", "b.b.b"), TestContext.Current.CancellationToken);
        await outbox.EnqueueAsync("receiver-a", "s-1", new OutboxItem("jti-3", "c.c.c"), TestContext.Current.CancellationToken);

        // Enqueue order keeps same-principal events in generation order across a pause (SSF 1.0 Section
        // 8.1.2.1); reading does not remove, as redelivery is the protocols' own.
        var head = await outbox.PendingAsync("receiver-a", "s-1", 2, TestContext.Current.CancellationToken);
        Assert.Equal(["jti-1", "jti-2"], head.Select(item => item.JwtId));
        Assert.Equal(3, (await outbox.PendingAsync("receiver-a", "s-1", null, TestContext.Current.CancellationToken)).Count);

        await outbox.AcknowledgeAsync("receiver-a", "s-1", ["jti-1", "jti-3"], TestContext.Current.CancellationToken);
        var remaining = Assert.Single(await outbox.PendingAsync("receiver-a", "s-1", null, TestContext.Current.CancellationToken));
        Assert.Equal("jti-2", remaining.JwtId);

        await outbox.ClearAsync("receiver-a", "s-1", TestContext.Current.CancellationToken);
        Assert.Empty(await outbox.PendingAsync("receiver-a", "s-1", null, TestContext.Current.CancellationToken));
        Assert.Empty(await outbox.PendingAsync("receiver-a", "never-seen", null, TestContext.Current.CancellationToken));
    }
    // A stream is identified by the (receiver, stream) pair, so two receivers may both name one "alerts".
    // Both outboxes are driven, as each composes its own key.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Outbox_TwoReceiversSharingAStreamName_DoNotShareAQueue(bool overTheCache)
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var cacheBacked = new DistributedCacheEventOutbox(
            new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions())));
        IEventOutbox outbox = overTheCache ? cacheBacked : new InMemoryEventOutbox();

        await outbox.EnqueueAsync("receiver-a", "alerts", new OutboxItem("for-a", "a.a.a"), cancellationToken);
        await outbox.EnqueueAsync("receiver-b", "alerts", new OutboxItem("for-b", "b.b.b"), cancellationToken);

        Assert.Equal(
            "for-a",
            Assert.Single(await outbox.PendingAsync("receiver-a", "alerts", null, cancellationToken)).JwtId);
        Assert.Equal(
            "for-b",
            Assert.Single(await outbox.PendingAsync("receiver-b", "alerts", null, cancellationToken)).JwtId);

        await outbox.AcknowledgeAsync("receiver-b", "alerts", ["for-b"], cancellationToken);
        Assert.Empty(await outbox.PendingAsync("receiver-b", "alerts", null, cancellationToken));
        Assert.Single(await outbox.PendingAsync("receiver-a", "alerts", null, cancellationToken));

        // Deleting or disabling a stream clears it, which must not reach the other receiver's queue.
        await outbox.ClearAsync("receiver-b", "alerts", cancellationToken);
        Assert.Single(await outbox.PendingAsync("receiver-a", "alerts", null, cancellationToken));
    }

    // Joined plainly, receiver "a:b" with stream "c" and receiver "a" with stream "b:c" would share a key.
    [Fact]
    public async Task DistributedOutbox_SeparatorInsideAnIdentity_StillAddressesTwoQueues()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var outbox = new DistributedCacheEventOutbox(
            new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions())));

        await outbox.EnqueueAsync("a:b", "c", new OutboxItem("left", "a.a.a"), cancellationToken);
        await outbox.EnqueueAsync("a", "b:c", new OutboxItem("right", "b.b.b"), cancellationToken);

        Assert.Equal(
            "left",
            Assert.Single(await outbox.PendingAsync("a:b", "c", null, cancellationToken)).JwtId);
        Assert.Equal(
            "right",
            Assert.Single(await outbox.PendingAsync("a", "b:c", null, cancellationToken)).JwtId);
    }
}
