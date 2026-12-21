// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Text.Json;
using System.Text.Json.Serialization;
using Abblix.SecurityEvents;
using Abblix.SecurityEvents.Abstractions;
using Abblix.SecurityEvents.Subjects;
using Abblix.SharedSignals.Model;
using Abblix.SharedSignals.Model.Delivery;
using Abblix.SharedSignals.Transmitter;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace Abblix.SharedSignals.UnitTests;

// Fan-out matches status, delivered types, subject coverage (SSF 1.0 Section 8.1.3.1), then the sharing
// policy (Section 9.2).
public class EventDispatcherTests
{
    private const string Issuer = "https://tr.example.com";
    private const string MembershipChanged = "https://example.com/events/membership-changed";

    // The dispatcher queues a SET unsigned, so what it minted is read by signing what it queued.
    private sealed class CapturingSigner : ISecurityEventTokenSigner
    {
        public List<SecurityEventToken> Signed { get; } = [];

        public Task<string> SignAsync(SecurityEventToken token, CancellationToken cancellationToken = default)
        {
            Signed.Add(token);
            return Task.FromResult($"signed.{token.JwtId}");
        }
    }

    private sealed class DenyAllPolicy : IEventSharingPolicy
    {
        public Task<bool> IsSharingPermittedAsync(
            StreamState stream,
            SecurityEventDescriptor descriptor,
            CancellationToken cancellationToken = default)
            => Task.FromResult(false);
    }

    private static StreamState CreateStream(
        string streamId,
        string status = StreamStatuses.Enabled,
        StreamSubjectsMode mode = StreamSubjectsMode.None,
        IReadOnlyList<StreamSubject>? added = null,
        IReadOnlyList<SubjectIdentifier>? removed = null,
        IReadOnlyList<string>? delivered = null) => new()
    {
        ReceiverId = "receiver-a",
        Status = status,
        SubjectsMode = mode,
        AddedSubjects = added ?? [],
        RemovedSubjects = removed ?? [],
        Configuration = new StreamConfiguration
        {
            StreamId = streamId,
            Issuer = Issuer,
            Audiences = [$"https://receiver.example.com/{streamId}"],
            EventsDelivered = delivered ?? [MembershipChanged],
            Delivery = new PollDeliveryMethod(new Uri($"https://tr.example.com/poll/{streamId}")),
        },
    };

    private static SecurityEventDescriptor Descriptor(SubjectIdentifier? subject = null) => new()
    {
        EventType = MembershipChanged,
        Subject = subject ?? new EmailSubject("jdoe@example.com"),
    };

    private static async Task<List<SecurityEventToken>> MintedAsync(
        InMemoryEventOutbox outbox,
        string streamId,
        ITransmitterIdentity? identity = null)
    {
        var signer = new CapturingSigner();
        var queued = new QueuedEventSigner(
            signer, identity ?? new OptionsTransmitterIdentity(new SharedSignalsTransmitterOptions { Issuer = Issuer }));
        foreach (var item in await outbox.PendingAsync("receiver-a", streamId, null, TestContext.Current.CancellationToken))
        {
            Assert.Equal($"signed.{item.JwtId}", await queued.SignAsync(item, TestContext.Current.CancellationToken));
        }

        return signer.Signed;
    }

    private static async Task<(EventDispatcher Dispatcher, InMemoryEventOutbox Outbox)>
        CreateDispatcherAsync(IEventSharingPolicy? policy, params StreamState[] streams)
    {
        var store = new InMemoryStreamStore();
        foreach (var stream in streams)
        {
            Assert.True(await store.TryCreateAsync(stream, TestContext.Current.CancellationToken));
        }

        var outbox = new InMemoryEventOutbox();
        return (new EventDispatcher(
            NullLogger<EventDispatcher>.Instance,
            store,
            outbox,
            new OptionsTransmitterIdentity(new SharedSignalsTransmitterOptions { Issuer = Issuer }),
            TestInstruments.Create(),
            policy), outbox);
    }

    // SSF 1.0 Section 4.1.6: a queued event is sent under the issuer the stream's configuration names at send.
    [Fact]
    public async Task AnEventQueuedBeforeTheIssuerChanged_IsSentUnderTheIssuerOfThatMoment()
    {
        var ct = TestContext.Current.CancellationToken;
        var store = new InMemoryStreamStore();
        Assert.True(await store.TryCreateAsync(CreateStream("s-1", mode: StreamSubjectsMode.All), ct));
        var identity = new SwitchableTransmitterIdentity("https://first.example.com");
        var outbox = new InMemoryEventOutbox();
        var dispatcher = new EventDispatcher(
            NullLogger<EventDispatcher>.Instance, store, outbox, identity, TestInstruments.Create());
        Assert.Equal(1, (await dispatcher.DispatchAsync(Descriptor(), ct)).Reached);

        identity.Issuer = "https://second.example.com";

        Assert.Equal("https://second.example.com", Assert.Single(await MintedAsync(outbox, "s-1", identity)).Issuer);
    }

    // The item shape a version that signs on enqueue reads back from a durable outbox.
    private sealed record PreviousOutboxItem(
        [property: JsonPropertyName("jti")] string JwtId,
        [property: JsonPropertyName("token")] string? CompactToken);

    // In a rolling deploy an older instance must read no token, so the item waits. Read as a token, the
    // unsigned form would be sent, refused as malformed and dropped.
    [Fact]
    public async Task AQueuedEvent_ReadByAnEarlierVersion_CarriesNoTokenForItToSend()
    {
        var (dispatcher, outbox) = await CreateDispatcherAsync(
            policy: null,
            CreateStream("s-1", mode: StreamSubjectsMode.All));
        Assert.Equal(1, (await dispatcher.DispatchAsync(Descriptor(), TestContext.Current.CancellationToken)).Reached);
        var item = Assert.Single(await outbox.PendingAsync("receiver-a", "s-1", null, TestContext.Current.CancellationToken));

        var asReadBefore = JsonSerializer.Deserialize<PreviousOutboxItem>(JsonSerializer.Serialize(item));

        Assert.NotNull(asReadBefore);
        Assert.Equal(item.JwtId, asReadBefore.JwtId);
        Assert.Null(asReadBefore.CompactToken);
    }

    [Fact]
    public async Task Dispatch_ReachesTheMatchingStream_AndMintsItsOwnSet()
    {
        var subject = new EmailSubject("jdoe@example.com");
        var (dispatcher, outbox) = await CreateDispatcherAsync(
            policy: null,
            CreateStream("s-1", added: [new StreamSubject(subject, Verified: true)]));

        var reached = (await dispatcher.DispatchAsync(
            Descriptor(subject), TestContext.Current.CancellationToken)).Reached;

        Assert.Equal(1, reached);
        var minted = Assert.Single(await MintedAsync(outbox, "s-1"));
        Assert.Equal(Issuer, minted.Issuer);
        Assert.Equal(["https://receiver.example.com/s-1"], minted.Audiences);
        Assert.Equal("jdoe@example.com", Assert.IsType<EmailSubject>(minted.GetSubjectId()).Email);
        Assert.NotNull(minted.Events);
        Assert.True(minted.Events.TryGetPayload(MembershipChanged, out _));
    }

    // CAEP Interoperability Profile 1.0 Section 2.4.4: a receiver assumes all subjects are included and adds
    // none, so under None it gets nothing, with no error on either side.
    [Theory]
    [InlineData(StreamSubjectsMode.All, 1)]
    [InlineData(StreamSubjectsMode.None, 0)]
    public async Task AStreamWithNoAddedSubjects_DeliversByItsMode(StreamSubjectsMode mode, int expected)
    {
        var subject = new EmailSubject("jdoe@example.com");
        var (dispatcher, outbox) = await CreateDispatcherAsync(
            policy: null,
            CreateStream("s-1", mode: mode));

        var result = await dispatcher.DispatchAsync(Descriptor(subject), TestContext.Current.CancellationToken);

        Assert.Equal(expected, result.Reached);
        Assert.Empty(result.NotReached);
        Assert.Equal(
            expected,
            (await outbox.PendingAsync("receiver-a", "s-1", null, TestContext.Current.CancellationToken)).Count);
    }

    [Fact]
    public async Task Dispatch_SkipsWhatDoesNotMatch()
    {
        var subject = new EmailSubject("jdoe@example.com");
        var covering = new StreamSubject(subject, Verified: true);
        var (dispatcher, outbox) = await CreateDispatcherAsync(
            policy: null,
            CreateStream("other-type", added: [covering], delivered: ["https://example.com/events/other"]),
            CreateStream("other-subject", added: [new StreamSubject(new EmailSubject("else@example.com"), true)]),
            CreateStream("disabled", status: StreamStatuses.Disabled, added: [covering]),
            CreateStream("paused", status: StreamStatuses.Paused, added: [covering]));

        var reached = (await dispatcher.DispatchAsync(
            Descriptor(subject), TestContext.Current.CancellationToken)).Reached;

        // Of the four, only the paused stream takes the event: pausing HOLDS events for later
        // (SSF 1.0 Section 8.1.2.1), and the hold is the outbox nobody drains.
        Assert.Equal(1, reached);
        Assert.Empty(await outbox.PendingAsync("receiver-a", "other-type", null, TestContext.Current.CancellationToken));
        Assert.Empty(await outbox.PendingAsync("receiver-a", "other-subject", null, TestContext.Current.CancellationToken));
        Assert.Empty(await outbox.PendingAsync("receiver-a", "disabled", null, TestContext.Current.CancellationToken));
        Assert.Single(await outbox.PendingAsync("receiver-a", "paused", null, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task AllMode_CoversEverything_ExceptTheRemoved()
    {
        var removed = new EmailSubject("optout@example.com");
        var (dispatcher, outbox) = await CreateDispatcherAsync(
            policy: null,
            CreateStream("s-all", mode: StreamSubjectsMode.All, removed: [removed]));

        Assert.Equal(1, (await dispatcher.DispatchAsync(
            Descriptor(new EmailSubject("anyone@example.com")), TestContext.Current.CancellationToken)).Reached);
        var toTheRemoved = await dispatcher.DispatchAsync(Descriptor(removed), TestContext.Current.CancellationToken);
        Assert.Equal(0, toTheRemoved.Reached);
        Assert.Empty(toTheRemoved.NotReached);

        Assert.Single(await outbox.PendingAsync("receiver-a", "s-all", null, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task SharingPolicy_VetoesAnOtherwiseMatchingDelivery()
    {
        // Section 9.2: an added subject is interest, not entitlement - the policy's silent "no"
        // must leave nothing behind that a receiver could observe.
        var subject = new EmailSubject("jdoe@example.com");
        var (dispatcher, outbox) = await CreateDispatcherAsync(
            new DenyAllPolicy(),
            CreateStream("s-1", added: [new StreamSubject(subject, Verified: true)]));

        var vetoed = await dispatcher.DispatchAsync(Descriptor(subject), TestContext.Current.CancellationToken);
        Assert.Equal(0, vetoed.Reached);
        Assert.Empty(vetoed.NotReached);
        Assert.Empty(await outbox.PendingAsync("receiver-a", "s-1", null, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task TargetedDispatch_IgnoresMatching_ForTheFrameworksOwnSignals()
    {
        // A stream-updated event precedes the stop and may be absent from events_delivered
        // (SSF 1.0 Sections 8.1.4, 8.1.5), so the targeted door skips every matching check.
        var stream = CreateStream("s-1", status: StreamStatuses.Disabled, delivered: []);
        var (dispatcher, outbox) = await CreateDispatcherAsync(policy: null, stream);

        await dispatcher.DispatchToStreamAsync(
            stream,
            new SecurityEventDescriptor
            {
                EventType = Events.SharedSignalsEventTypes.StreamUpdated,
                Subject = new OpaqueSubject("s-1"),
                Payload = new Events.StreamUpdatedEventPayload { Status = StreamStatuses.Disabled },
            },
            cancellationToken: TestContext.Current.CancellationToken);

        var minted = Assert.Single(await MintedAsync(outbox, "s-1"));
        Assert.Equal("s-1", Assert.IsType<OpaqueSubject>(minted.GetSubjectId()).Id);
    }
}
