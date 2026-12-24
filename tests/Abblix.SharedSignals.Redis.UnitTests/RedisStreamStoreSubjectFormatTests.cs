// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Text.Json;
using System.Text.Json.Serialization;
using Abblix.SecurityEvents.Infrastructure;
using Abblix.SecurityEvents.Subjects;
using Abblix.SharedSignals.Infrastructure;
using Abblix.SharedSignals.Model.Delivery;
using Abblix.SharedSignals.Transmitter;
using Abblix.Tests.Shared;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using StackExchange.Redis;
using Xunit;
using StreamConfiguration = Abblix.SharedSignals.Model.StreamConfiguration;

namespace Abblix.SharedSignals.Redis.UnitTests;

// Subjects in a format of the host's own, which the built-in vocabulary cannot read back.
public sealed class RedisStreamStoreSubjectFormatTests(RedisFixture redis)
{
    private const string Partition = "tenant-1";

    // An issuer unique per test keeps its streams on a hash of its own.
    private readonly SharedSignalsTransmitterOptions _withoutTheConverter =
        new() { Issuer = $"https://transmitter.example.com/{Guid.NewGuid():N}" };

    private SharedSignalsTransmitterOptions WithTheConverter => _withoutTheConverter with
    {
        SubjectConverter = new SubjectIdentifierJsonConverter(
            new Dictionary<string, Type> { [BadgeSubject.FormatName] = typeof(BadgeSubject) }),
    };

    [Theory]
    [InlineData(null)]
    [InlineData(Partition)]
    public async Task ASubjectOfTheHostsFormat_IsReadBack_WithTheConverter(string? partition)
    {
        var ct = TestContext.Current.CancellationToken;
        var store = StoreOf(WithTheConverter, partition);
        Assert.True(await store.TryCreateAsync(NewStream(), ct));

        var created = await store.FindAsync(ReceiverId, StreamId, ct);
        Assert.True(await store.UpdateAsync(WithBadge(created!), ct));

        AssertHoldsTheBadge(await store.FindAsync(ReceiverId, StreamId, ct));
        AssertHoldsTheBadge(Assert.Single(await store.ListAllAsync(ct)));
    }

    [Fact]
    public async Task ASubjectTheStoreCannotReadBack_IsNotWritten_AndTheStreamStays()
    {
        var ct = TestContext.Current.CancellationToken;
        var store = StoreOf(_withoutTheConverter);
        Assert.True(await store.TryCreateAsync(NewStream(), ct));
        var created = await store.FindAsync(ReceiverId, StreamId, ct);

        var refusal = await Assert.ThrowsAsync<InvalidOperationException>(
            () => store.UpdateAsync(WithBadge(created!), ct));

        Assert.Contains(nameof(SharedSignalsTransmitterOptions.SubjectConverter), refusal.Message);
        var kept = await store.FindAsync(ReceiverId, StreamId, ct);
        Assert.Equal(created!.Version, kept!.Version);
        Assert.Empty(kept.AddedSubjects);
    }

    [Fact]
    public async Task ANewStreamTheStoreCannotReadBack_IsNotWritten()
    {
        var ct = TestContext.Current.CancellationToken;
        var store = StoreOf(_withoutTheConverter);

        await Assert.ThrowsAsync<InvalidOperationException>(() => store.TryCreateAsync(WithBadge(NewStream()), ct));

        Assert.Null(await store.FindAsync(ReceiverId, StreamId, ct));
    }

    [Fact]
    public async Task AStreamStoredWithoutTheConverter_IsReadAgain_OnceItIsSet()
    {
        var ct = TestContext.Current.CancellationToken;
        await PlantAsync(HashKey);

        var failure = await Assert.ThrowsAsync<InvalidOperationException>(
            () => StoreOf(_withoutTheConverter).FindAsync(ReceiverId, StreamId, ct));
        Assert.Contains(nameof(SharedSignalsTransmitterOptions.SubjectConverter), failure.Message);

        var store = StoreOf(WithTheConverter);
        var read = await store.FindAsync(ReceiverId, StreamId, ct);
        AssertHoldsTheBadge(read);
        AssertHoldsTheBadge(Assert.Single(await store.ListAllAsync(ct)));
        Assert.True(await store.UpdateAsync(read! with { AddedSubjects = [] }, ct));
    }

    [Theory]
    [InlineData(null)]
    [InlineData(Partition)]
    public async Task AStreamThatCannotBeRead_IsLogged_AndTheOthersAreListed(string? partition)
    {
        var ct = TestContext.Current.CancellationToken;
        var logger = new RecordingLogger<RedisStreamStore>();
        await using var provider = new ServiceCollection()
            .AddSingleton<IConnectionMultiplexer>(redis.Connection)
            .AddSingleton(_withoutTheConverter)
            .AddSingleton<ILogger<RedisStreamStore>>(logger)
            .AddSharedSignalsRedisStreamStore()
            .BuildServiceProvider();
        var registered = (IPartitionedStreamStore)provider.GetRequiredService<IStreamStore>();
        var store = partition is null ? registered : registered.Partition(partition);
        Assert.True(await store.TryCreateAsync(NewStream(healthy: true), ct));
        var hashKey = partition is null ? HashKey : $"{HashKey}:{partition}";
        await PlantAsync(hashKey);

        Assert.Equal(HealthyStreamId, Assert.Single(await store.ListAllAsync(ct)).StreamId);

        var (level, eventId, message) = Assert.Single(logger.Entries);
        Assert.Equal(LogLevel.Error, level);
        Assert.Equal(LogEvents.Transmitter.StreamNotRead, eventId);
        Assert.Contains($"{ReceiverId}|{StreamId} ", message);
        Assert.Contains($"{hashKey} ", message);
        Assert.IsType<JsonException>(Assert.Single(logger.Exceptions), exactMatch: false);
    }

    [Fact]
    public async Task AnUndeclaredStreamThatCannotBeRead_IsLogged_AndTheDeclaredOneIsListed()
    {
        var logger = new RecordingLogger<RedisStreamStore>();
        await using var provider = new ServiceCollection()
            .AddSingleton<IConnectionMultiplexer>(redis.Connection)
            .AddSecurityEvents()
            .AddSharedSignalsTransmitter(_withoutTheConverter)
            .AddSingleton<ILogger<RedisStreamStore>>(logger)
            .AddSharedSignalsRedisConfiguredStreams(
                [new ConfiguredStream
                {
                    ReceiverId = ReceiverId,
                    StreamId = HealthyStreamId,
                    PushEndpointUrl = new Uri("https://receiver.example.com/events"),
                }])
            .BuildServiceProvider();
        await PlantAsync(HashKey);

        var listed = await provider.GetRequiredService<IStreamStore>().ListAllAsync(
            TestContext.Current.CancellationToken);

        Assert.Equal(HealthyStreamId, Assert.Single(listed).StreamId);
        Assert.NotEmpty(logger.Entries);
        Assert.All(logger.Entries, entry => Assert.Equal(LogEvents.Transmitter.StreamNotRead, entry.EventId));
    }

    private const string ReceiverId = "receiver-1";
    private const string StreamId = "stream-1";
    private const string HealthyStreamId = "stream-2";

    // Spelled out rather than asked of the store: planting must not move with the store.
    private string HashKey
        => $"Abblix.SharedSignals:RedisStreamStore:{Uri.EscapeDataString(_withoutTheConverter.Issuer)}";

    private IStreamStore StoreOf(SharedSignalsTransmitterOptions options, string? partition = null)
    {
        var store = new RedisStreamStore(redis.Connection, options);
        return partition is null ? store : store.Partition(partition);
    }

    // The document the store wrote before it checked that it can read it back.
    private Task PlantAsync(string hashKey)
        => redis.Connection.GetDatabase().HashSetAsync(
            hashKey,
            $"{ReceiverId}|{StreamId}",
            JsonSerializer.Serialize(
                WithBadge(NewStream()) with { Version = Guid.NewGuid().ToString("N") },
                new JsonSerializerOptions { Converters = { new JsonStringEnumConverter() } }));

    private static StreamState NewStream(bool healthy = false) => new()
    {
        ReceiverId = ReceiverId,
        SubjectsMode = StreamSubjectsMode.None,
        Configuration = new StreamConfiguration
        {
            StreamId = healthy ? HealthyStreamId : StreamId,
            Issuer = "https://transmitter.example.com",
            Audiences = ["https://receiver.example.com/events"],
            EventsDelivered = ["https://transmitter.example.com/events/example"],
            Delivery = new PushDeliveryMethod(new Uri("https://receiver.example.com/events")),
        },
    };

    private static StreamState WithBadge(StreamState stream)
        => stream with { AddedSubjects = [new StreamSubject(new BadgeSubject("badge-1"), true)] };

    private static void AssertHoldsTheBadge(StreamState? stream)
    {
        Assert.NotNull(stream);
        Assert.Equal("badge-1", Assert.IsType<BadgeSubject>(Assert.Single(stream.AddedSubjects).Subject).Badge);
    }

    private sealed class BadgeSubject : SubjectIdentifier
    {
        public const string FormatName = "urn:example:badge";

        [JsonConstructor]
        public BadgeSubject(string badge)
            : base(FormatName)
        {
            Badge = RequirePresent(badge, "badge");
        }

        [JsonPropertyName("badge")]
        public string Badge { get; }
    }
}
