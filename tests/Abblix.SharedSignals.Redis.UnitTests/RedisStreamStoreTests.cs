// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Text.Json;
using System.Text.Json.Serialization;
using Abblix.DependencyInjection;
using Abblix.SecurityEvents.Subjects;
using Abblix.SharedSignals.Model;
using Abblix.SharedSignals.Model.Delivery;
using Abblix.SharedSignals.Transmitter;
using Abblix.Tests.Shared;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using StackExchange.Redis;
using Xunit;
using StreamConfiguration = Abblix.SharedSignals.Model.StreamConfiguration;

namespace Abblix.SharedSignals.Redis.UnitTests;

public sealed class RedisStreamStoreTests(RedisFixture redis)
{
    private static readonly SharedSignalsTransmitterOptions Options = new() { Issuer = "https://transmitter.example.com" };

    // Spelled out rather than asked of the store: planting and raw reads must not move with the store.
    private static readonly RedisKey HashKey =
        $"Abblix.SharedSignals:RedisStreamStore:{Uri.EscapeDataString(Options.Issuer)}";

    private RedisStreamStore NewStore() => new(redis.Connection, Options);

    // A receiver unique per test, so the shared hash never couples test runs.
    private readonly string _receiver = $"receiver-{Guid.NewGuid():N}";

    private StreamState NewState(string streamId, string status = StreamStatuses.Enabled)
        => NewState(_receiver, streamId, status);

    private static StreamState NewState(string receiverId, string streamId, string status = StreamStatuses.Enabled) => new()
    {
        ReceiverId = receiverId,
        Status = status,
        SubjectsMode = StreamSubjectsMode.All,
        Configuration = new StreamConfiguration
        {
            StreamId = streamId,
            Issuer = "https://transmitter.example.com",
            Audiences = ["https://receiver.example.com/events"],
            EventsDelivered = ["https://transmitter.example.com/events/example"],
            Delivery = new PushDeliveryMethod(new Uri("https://receiver.example.com/events")),
        },
    };

    // A careless serialization flattens the polymorphic delivery method into an empty object with no error.
    [Fact]
    public async Task ACreatedStream_IsFoundWhole_AndASecondCreateIsRefused()
    {
        var store = NewStore();
        var streamId = Guid.NewGuid().ToString("N");

        Assert.True(await store.TryCreateAsync(NewState(streamId), TestContext.Current.CancellationToken));
        Assert.False(await store.TryCreateAsync(NewState(streamId), TestContext.Current.CancellationToken));

        var found = await store.FindAsync(_receiver, streamId, TestContext.Current.CancellationToken);
        Assert.NotNull(found);
        Assert.Equal(_receiver, found.ReceiverId);
        Assert.Equal(StreamSubjectsMode.All, found.SubjectsMode);
        var delivery = Assert.IsType<PushDeliveryMethod>(found.Configuration.Delivery);
        Assert.Equal(new Uri("https://receiver.example.com/events"), delivery.EndpointUrl);
    }

    // Update must be atomic: with exists-then-set, a concurrent delete is silently undone by the set.
    [Fact]
    public async Task Update_ReplacesTheExisting_AndRefusesTheAbsent()
    {
        var store = NewStore();
        var streamId = Guid.NewGuid().ToString("N");

        var ct = TestContext.Current.CancellationToken;

        Assert.False(await store.UpdateAsync(NewState(streamId), ct));

        Assert.True(await store.TryCreateAsync(NewState(streamId), ct));

        // The write carries the version it was read with, which is what the script compares.
        var read = await store.FindAsync(_receiver, streamId, ct);
        Assert.True(await store.UpdateAsync(read! with { Status = StreamStatuses.Paused }, ct));
        Assert.Equal(StreamStatuses.Paused, (await store.FindAsync(_receiver, streamId, ct))!.Status);

        // The same write again is refused: it is built from a stale copy.
        Assert.False(await store.UpdateAsync(read with { Status = StreamStatuses.Disabled }, ct));
        Assert.Equal(StreamStatuses.Paused, (await store.FindAsync(_receiver, streamId, ct))!.Status);
    }

    // A registration stored without a version member reads with a null version, and judging its write against
    // a marker it cannot contain would refuse every change forever.
    [Fact]
    public async Task AStreamStoredBeforeVersionsExisted_CanStillBeUpdated()
    {
        var ct = TestContext.Current.CancellationToken;
        var store = NewStore();
        var streamId = Guid.NewGuid().ToString("N");

        await redis.Connection.GetDatabase().HashSetAsync(
            HashKey,
            $"{Uri.EscapeDataString(_receiver)}|{Uri.EscapeDataString(streamId)}",
            WithoutVersion(NewState(streamId)));

        try
        {
            var read = await store.FindAsync(_receiver, streamId, ct);
            Assert.NotNull(read);
            Assert.Null(read.Version);

            Assert.True(await store.UpdateAsync(read with { Status = StreamStatuses.Paused }, ct));

            var updated = await store.FindAsync(_receiver, streamId, ct);
            Assert.Equal(StreamStatuses.Paused, updated!.Status);
            Assert.NotNull(updated.Version);

            // Ordinary from here on: the versionless copy no longer replaces anything, or admitting
            // it would leave the stream permanently unguarded instead of migrating it once.
            Assert.False(await store.UpdateAsync(read with { Status = StreamStatuses.Disabled }, ct));
            Assert.Equal(
                StreamStatuses.Paused, (await store.FindAsync(_receiver, streamId, ct))!.Status);
        }
        finally
        {
            await store.DeleteAsync(_receiver, streamId, ct);
        }
    }

    // The version member must be ABSENT, not empty: the two differ to anything comparing text.
    private static string WithoutVersion(StreamState state)
    {
        var document = JsonSerializer.SerializeToNode(
                state,
                new JsonSerializerOptions { Converters = { new JsonStringEnumConverter() } })!
            .AsObject();

        document.Remove("version");
        return document.ToJsonString();
    }

    [Fact]
    public async Task EachPartition_KeepsItsStreamsOnAHashOfItsOwn()
    {
        var ct = TestContext.Current.CancellationToken;
        var store = NewStore();
        var (first, second) = ($"tenant-{Guid.NewGuid():N}", $"tenant-{Guid.NewGuid():N}");
        var (firstStream, secondStream) = (Guid.NewGuid().ToString("N"), Guid.NewGuid().ToString("N"));

        Assert.True(await store.Partition(first).TryCreateAsync(NewState(firstStream), ct));
        Assert.True(await store.Partition(second).TryCreateAsync(NewState(secondStream), ct));

        var database = redis.Connection.GetDatabase();
        Assert.Equal(firstStream, Assert.Single(await store.Partition(first).ListAllAsync(ct)).StreamId);
        Assert.Equal(secondStream, Assert.Single(await store.Partition(second).ListAllAsync(ct)).StreamId);
        Assert.Equal(1, await database.HashLengthAsync($"{HashKey}:{first}"));
        Assert.Equal(1, await database.HashLengthAsync($"{HashKey}:{second}"));
        Assert.DoesNotContain(
            await store.ListAllAsync(ct),
            stream => stream.StreamId == firstStream || stream.StreamId == secondStream);
    }

    [Fact]
    public async Task AStream_IsInvisible_UnderAnotherReceiver()
    {
        var store = NewStore();
        var streamId = Guid.NewGuid().ToString("N");
        await store.TryCreateAsync(NewState(streamId), TestContext.Current.CancellationToken);

        Assert.Null(await store.FindAsync($"{_receiver}-other", streamId, TestContext.Current.CancellationToken));
        Assert.Empty(await store.ListAsync($"{_receiver}-other", TestContext.Current.CancellationToken));
        Assert.Contains(
            await store.ListAllAsync(TestContext.Current.CancellationToken),
            stream => stream.ReceiverId == _receiver && stream.StreamId == streamId);
    }

    // The receiver id is whatever the host's authentication produced, so it may hold the separator: raw,
    // ("a|b", "c") and ("a", "b|c") both give the field "a|b|c".
    [Fact]
    public async Task AReceiverIdCarryingTheSeparator_CannotReachAForeignStream()
    {
        var store = NewStore();

        var victim = await store.TryCreateAsync(
            NewState(receiverId: $"{_receiver}|left", streamId: "right"),
            TestContext.Current.CancellationToken);
        Assert.True(victim);

        // Same characters, split one position later. Unescaped these address one field.
        Assert.Null(await store.FindAsync(
            _receiver, $"left|right", TestContext.Current.CancellationToken));

        Assert.True(await store.TryCreateAsync(
            NewState(receiverId: _receiver, streamId: "left|right"),
            TestContext.Current.CancellationToken));

        Assert.Equal(
            "right",
            (await store.FindAsync($"{_receiver}|left", "right", TestContext.Current.CancellationToken))!
                .StreamId);
    }

    [Fact]
    public async Task Delete_AnswersTrueOnce()
    {
        var store = NewStore();
        var streamId = Guid.NewGuid().ToString("N");
        await store.TryCreateAsync(NewState(streamId), TestContext.Current.CancellationToken);

        Assert.True(await store.DeleteAsync(_receiver, streamId, TestContext.Current.CancellationToken));
        Assert.False(await store.DeleteAsync(_receiver, streamId, TestContext.Current.CancellationToken));
        Assert.Null(await store.FindAsync(_receiver, streamId, TestContext.Current.CancellationToken));
    }

    // A transaction conditioned on a field watches the whole KEY, so any neighbour's write would abort it.
    // Only a second connection makes the writes concurrent at the SERVER.
    [Fact]
    public async Task Update_KeepsItsMeaning_WhileAnotherConnectionWrites()
    {
        var ct = TestContext.Current.CancellationToken;
        var store = NewStore();
        var streamId = Guid.NewGuid().ToString("N");
        Assert.True(await store.TryCreateAsync(NewState(streamId), ct));

        await using var noisy = await ConnectionMultiplexer.ConnectAsync(redis.Connection.Configuration);
        var neighbour = new RedisStreamStore(noisy, Options);
        var neighbourReceiver = $"{_receiver}-neighbour";
        var neighbourStream = Guid.NewGuid().ToString("N");
        Assert.True(await neighbour.TryCreateAsync(
            NewState(neighbourReceiver, neighbourStream), ct));

        using var noise = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var writing = Task.Run(
            async () =>
            {
                while (!noise.IsCancellationRequested)
                    await neighbour.UpdateAsync(NewState(neighbourReceiver, neighbourStream), noise.Token);
            },
            noise.Token);

        try
        {
            // Each write reads first, so it carries the version it replaces. A write is judged against ITS OWN
            // stream, never against what else the connection is doing.
            var refusals = 0;
            for (var attempt = 0; attempt < 200; attempt++)
            {
                var current = await store.FindAsync(_receiver, streamId, ct);
                if (!await store.UpdateAsync(current! with { Status = StreamStatuses.Paused }, ct))
                    refusals++;
            }

            Assert.Equal(0, refusals);
        }
        finally
        {
            await noise.CancelAsync();
            try
            {
                await writing;
            }
            catch (OperationCanceledException)
            {
                // Cancellation is how the writer is stopped, not a failure of it.
            }

            await neighbour.DeleteAsync(neighbourReceiver, neighbourStream, ct);
        }
    }

    // Listings skip an unreadable entry so the dispatcher keeps delivering, while a lookup of that stream
    // fails loudly rather than reporting it absent.
    [Fact]
    public async Task AnUnreadableEntry_IsSkippedByListings_AndThrowsOnItsOwnLookup()
    {
        var ct = TestContext.Current.CancellationToken;
        var store = NewStore();
        var healthy = Guid.NewGuid().ToString("N");
        Assert.True(await store.TryCreateAsync(NewState(healthy), ct));

        // Written straight into the hash, the way a version with another shape would have left it.
        var broken = Guid.NewGuid().ToString("N");
        await redis.Connection.GetDatabase().HashSetAsync(
            HashKey,
            $"{Uri.EscapeDataString(_receiver)}|{Uri.EscapeDataString(broken)}",
            "{not json at all");

        try
        {
            Assert.Contains(await store.ListAllAsync(ct), stream => stream.StreamId == healthy);
            Assert.DoesNotContain(await store.ListAsync(_receiver, ct), stream => stream.StreamId == broken);

            await Assert.ThrowsAsync<InvalidOperationException>(
                () => store.FindAsync(_receiver, broken, ct));
        }
        finally
        {
            await store.DeleteAsync(_receiver, broken, ct);
        }
    }

    // Added and removed subjects are polymorphic, and a minimal state never touches them.
    [Fact]
    public async Task AFullyPopulatedRegistration_SurvivesWhole()
    {
        var ct = TestContext.Current.CancellationToken;
        var store = NewStore();
        var streamId = Guid.NewGuid().ToString("N");

        var stored = NewState(streamId, StreamStatuses.Paused) with
        {
            StatusReason = "receiver asked",
            AddedSubjects =
                [new StreamSubject(new IssSubSubject("https://account.example.com", "sub-1"), true)],
            RemovedSubjects = [new OpaqueSubject("opaque-2")],
            LastVerificationRequestAt = new DateTimeOffset(2026, 1, 2, 3, 4, 5, TimeSpan.FromHours(3)),
        };

        Assert.True(await store.TryCreateAsync(stored, ct));

        var read = await store.FindAsync(_receiver, streamId, ct);
        Assert.NotNull(read);
        Assert.Equal(StreamStatuses.Paused, read.Status);
        Assert.Equal("receiver asked", read.StatusReason);
        Assert.Equal(stored.LastVerificationRequestAt, read.LastVerificationRequestAt);

        var added = Assert.IsType<IssSubSubject>(Assert.Single(read.AddedSubjects).Subject);
        Assert.Equal("sub-1", added.Subject);
        Assert.IsType<OpaqueSubject>(Assert.Single(read.RemovedSubjects));
    }

    // An enum stored as its ordinal is reinterpreted when reordered, and a property-named member resets on a
    // rename: a paused stream would come back enabled.
    [Fact]
    public async Task TheStoredShape_IsPinned_NotDerivedFromCSharpNames()
    {
        var ct = TestContext.Current.CancellationToken;
        var store = NewStore();
        var streamId = Guid.NewGuid().ToString("N");
        Assert.True(await store.TryCreateAsync(NewState(streamId, StreamStatuses.Paused), ct));

        var raw = (await redis.Connection.GetDatabase().HashGetAsync(
            HashKey,
            $"{Uri.EscapeDataString(_receiver)}|{Uri.EscapeDataString(streamId)}")).ToString();

        Assert.Contains($"\"subjects_mode\":\"{nameof(StreamSubjectsMode.All)}\"", raw, StringComparison.Ordinal);
        Assert.Contains("\"receiver_id\":", raw, StringComparison.Ordinal);
        Assert.Contains($"\"status\":\"{StreamStatuses.Paused}\"", raw, StringComparison.Ordinal);

        // The computed duplicate of the configuration's own member is not written at all.
        Assert.DoesNotContain("\"StreamId\":", raw, StringComparison.Ordinal);
    }

    // Without the issuer in the key, two transmitters on one Redis would deliver their signed events to
    // each other's receivers.
    [Fact]
    public async Task AnotherTransmittersRegistry_IsNotVisible()
    {
        var ct = TestContext.Current.CancellationToken;
        var store = NewStore();
        var other = new RedisStreamStore(
            redis.Connection,
            new SharedSignalsTransmitterOptions { Issuer = "https://other-transmitter.example.com" });

        var mine = Guid.NewGuid().ToString("N");
        var theirs = Guid.NewGuid().ToString("N");
        Assert.True(await store.TryCreateAsync(NewState(mine), ct));
        Assert.True(await other.TryCreateAsync(NewState(theirs), ct));

        try
        {
            Assert.DoesNotContain(await store.ListAllAsync(ct), stream => stream.StreamId == theirs);
            Assert.DoesNotContain(await other.ListAllAsync(ct), stream => stream.StreamId == mine);
            Assert.Null(await store.FindAsync(_receiver, theirs, ct));
        }
        finally
        {
            await other.DeleteAsync(_receiver, theirs, ct);
        }
    }

    [Fact]
    public void TheRegistration_WinsOverTheDefault_InAnyOrder()
    {
        var before = new ServiceCollection();
        before.AddSingleton<StackExchange.Redis.IConnectionMultiplexer>(redis.Connection);
        before.AddSingleton(Options);
        before.AddSharedSignalsRedisStreamStore();
        before.TryAddSingleton<IStreamStore, InMemoryStreamStore>();
        Assert.IsType<RedisStreamStore>(
            before.BuildServiceProvider().GetRequiredService<IStreamStore>());

        var after = new ServiceCollection();
        after.AddSingleton<StackExchange.Redis.IConnectionMultiplexer>(redis.Connection);
        after.AddSingleton(Options);
        after.TryAddSingleton<IStreamStore, InMemoryStreamStore>();
        after.AddSharedSignalsRedisStreamStore();
        Assert.IsType<RedisStreamStore>(
            after.BuildServiceProvider().GetRequiredService<IStreamStore>());
    }

    [Fact]
    public async Task TheRegisteredStore_IsFoundByItsType()
    {
        await using var provider = Registered(logging: true)
            .AddAlias<IPartitionedStreamStore, RedisStreamStore>()
            .AddKeyedAlias<IStreamStore, RedisStreamStore>(InnerKey)
            .BuildServiceProvider();

        Assert.IsType<RedisStreamStore>(provider.GetRequiredService<IPartitionedStreamStore>());
        Assert.IsType<RedisStreamStore>(provider.GetRequiredKeyedService<IStreamStore>(InnerKey));
    }

    [Fact]
    public async Task TheRegisteredStore_CanBeWrapped_ThroughAKeyedAlias()
    {
        var services = Registered(logging: true);
        services.AddKeyedAlias<IStreamStore, IStreamStore>(InnerKey);
        services.AddSingleton<IStreamStore>(
            provider => new Wrapper(provider.GetRequiredKeyedService<IStreamStore>(InnerKey)));
        await using var provider = services.BuildServiceProvider();

        var wrapper = Assert.IsType<Wrapper>(provider.GetRequiredService<IStreamStore>());
        Assert.IsType<RedisStreamStore>(wrapper.Inner);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task TheContainer_BuildsTheStore_WithOrWithoutLogging(bool logging)
    {
        await using var provider = Registered(logging).BuildServiceProvider();

        var store = Assert.IsType<RedisStreamStore>(provider.GetRequiredService<IStreamStore>());

        Assert.Empty(await store.ListAsync(_receiver, TestContext.Current.CancellationToken));
    }

    // Two constructors fit, so the marked one decides.
    [Fact]
    public async Task ActivatorUtilities_BuildTheStore()
    {
        await using var provider = Registered(logging: true).BuildServiceProvider();

        Assert.NotNull(ActivatorUtilities.CreateInstance<RedisStreamStore>(provider));
        Assert.NotNull(provider.CreateService<RedisStreamStore>());
    }

    private const string InnerKey = "inner";

    private IServiceCollection Registered(bool logging)
    {
        var services = new ServiceCollection();
        services.AddSingleton<IConnectionMultiplexer>(redis.Connection);
        services.AddSingleton(Options);
        if (logging)
            services.AddLogging();
        return services.AddSharedSignalsRedisStreamStore();
    }

    private sealed class Wrapper(IStreamStore inner) : IStreamStore
    {
        public IStreamStore Inner => inner;

        public Task<bool> TryCreateAsync(StreamState stream, CancellationToken cancellationToken = default)
            => inner.TryCreateAsync(stream, cancellationToken);

        public Task<StreamState?> FindAsync(
            string receiverId, string streamId, CancellationToken cancellationToken = default)
            => inner.FindAsync(receiverId, streamId, cancellationToken);

        public Task<IReadOnlyList<StreamState>> ListAsync(
            string receiverId, CancellationToken cancellationToken = default)
            => inner.ListAsync(receiverId, cancellationToken);

        public Task<IReadOnlyList<StreamState>> ListAllAsync(CancellationToken cancellationToken = default)
            => inner.ListAllAsync(cancellationToken);

        public Task<bool> UpdateAsync(StreamState stream, CancellationToken cancellationToken = default)
            => inner.UpdateAsync(stream, cancellationToken);

        public Task<bool> DeleteAsync(
            string receiverId, string streamId, CancellationToken cancellationToken = default)
            => inner.DeleteAsync(receiverId, streamId, cancellationToken);
    }
}
