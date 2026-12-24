// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using System.Net.Mime;
using Abblix.SharedSignals.Model;
using Abblix.SharedSignals.Model.Delivery;
using Abblix.SharedSignals.Transmitter;
using Abblix.SecurityEvents.Delivery;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace Abblix.SharedSignals.UnitTests;

// Push delivery of RFC 8935 and polling of RFC 8936.
public class TransmitterDeliveryTests
{
    private static StreamState PushStream(string status = StreamStatuses.Enabled) => new()
    {
        ReceiverId = "receiver-a",
        Status = status,
        SubjectsMode = StreamSubjectsMode.None,
        Configuration = new StreamConfiguration
        {
            StreamId = "s-1",
            Issuer = "https://tr.example.com",
            Audiences = ["https://receiver.example.com"],
            EventsDelivered = [],
            Delivery = new PushDeliveryMethod(new Uri("https://receiver.example.com/events"))
            {
                AuthorizationHeader = "Bearer push-secret",
            },
        },
    };

    // An operator permission, not a relaxation: otherwise the policy would resolve the name over the network.
    private static ReceiverAddressPolicy ReachingTheTestReceiver => new(new SharedSignalsTransmitterOptions
    {
        Issuer = "https://tr.example.com",
        AllowedReceiverAddresses = [new Uri("https://receiver.example.com")],
    });

    private static async Task<InMemoryEventOutbox> OutboxWithAsync(params OutboxItem[] items)
    {
        var outbox = new InMemoryEventOutbox();
        foreach (var item in items)
        {
            await outbox.EnqueueAsync("receiver-a", "s-1", item, TestContext.Current.CancellationToken);
        }

        return outbox;
    }

    [Fact]
    public async Task Push_DeliversInOrder_WithTheMediaTypeAndTheReceiversAuthorization()
    {
        var handler = new StubHttpHandler()
            .Enqueue(HttpStatusCode.Accepted)
            .Enqueue(HttpStatusCode.Accepted);
        var outbox = await OutboxWithAsync(new OutboxItem("jti-1", "a.a.a"), new OutboxItem("jti-2", "b.b.b"));
        var sender = new PushDeliverySender(handler.CreateClient(), outbox, ReachingTheTestReceiver, NullLogger<PushDeliverySender>.Instance, TestInstruments.Create(), TestQueuedEventSigner.Create());

        var outcome = await sender.SendPendingAsync(PushStream(), TestContext.Current.CancellationToken);

        Assert.Equal(new PushDeliveryPassOutcome(Delivered: 2, Rejected: 0), outcome);
        Assert.Empty(await outbox.PendingAsync("receiver-a", "s-1", null, TestContext.Current.CancellationToken));
        Assert.Equal(["a.a.a", "b.b.b"], handler.Requests.Select(request => request.Body));
    }

    [Fact]
    public async Task Push_BadRequest_IsTerminal_AndTransientFailureStopsThePass()
    {
        // The 400 is the receiver's judgment of THAT SET, so it is dropped and the pass goes on; the 503 is the
        // world's weather, so the pass stops and the rest waits in order.
        var handler = new StubHttpHandler()
            .Enqueue(HttpStatusCode.BadRequest, """{"err": "invalid_audience", "description": "-"}""")
            .Enqueue(HttpStatusCode.ServiceUnavailable);
        var outbox = await OutboxWithAsync(
            new OutboxItem("jti-1", "a.a.a"),
            new OutboxItem("jti-2", "b.b.b"),
            new OutboxItem("jti-3", "c.c.c"));
        var sender = new PushDeliverySender(handler.CreateClient(), outbox, ReachingTheTestReceiver, NullLogger<PushDeliverySender>.Instance, TestInstruments.Create(), TestQueuedEventSigner.Create());

        var outcome = await sender.SendPendingAsync(PushStream(), TestContext.Current.CancellationToken);

        Assert.Equal(new PushDeliveryPassOutcome(Delivered: 0, Rejected: 1), outcome);
        Assert.Equal(
            ["jti-2", "jti-3"],
            (await outbox.PendingAsync("receiver-a", "s-1", null, TestContext.Current.CancellationToken))
            .Select(item => item.JwtId));
    }

    // The receiver's reason reaches nobody else. One line per pass, not per SET; the level and event id are
    // asserted because a log pipeline filters on them.
    [Fact]
    public async Task Push_BadRequest_CarriesTheReceiversReasonIntoTheLog_OncePerPass()
    {
        var handler = new StubHttpHandler();
        for (var i = 0; i < 3; i++)
        {
            handler.Enqueue(
                HttpStatusCode.BadRequest,
                """{"err": "invalid_audience", "description": "aud names a receiver this stream is not"}""");
        }

        var outbox = await OutboxWithAsync(
            new OutboxItem("jti-1", "a.a.a"), new OutboxItem("jti-2", "b.b.b"), new OutboxItem("jti-3", "c.c.c"));
        var logger = new CapturingLogger<PushDeliverySender>();

        var sender = new PushDeliverySender(handler.CreateClient(), outbox, ReachingTheTestReceiver, logger, TestInstruments.Create(), TestQueuedEventSigner.Create());
        var outcome = await sender.SendPendingAsync(PushStream(), TestContext.Current.CancellationToken);

        Assert.Equal(3, outcome.Rejected);

        var written = Assert.Single(logger.Written);
        Assert.Equal(LogLevel.Warning, written.Level);
        Assert.Equal(LogEvents.Transmitter.SetsRefusedByReceiver, written.Event.Id);
        Assert.Contains("invalid_audience", written.Text, StringComparison.Ordinal);
        Assert.Contains("aud names a receiver this stream is not", written.Text, StringComparison.Ordinal);

        // The count and the stream are asserted where they belong in the sentence: a pair swapped at the
        // call site renders a plausible line and compiles, because both sides are what the template expects.
        Assert.Contains("refused 3 SET(s)", written.Text, StringComparison.Ordinal);
        Assert.Contains("on stream s-1", written.Text, StringComparison.Ordinal);
    }

    // A signing fault is this side's, so it is logged as an error, not the warning a receiver's refusal is.
    [Fact]
    public async Task Push_ASetThatCannotBeSigned_IsAnErrorAndHoldsTheQueue()
    {
        var handler = new StubHttpHandler();
        var outbox = await OutboxWithAsync(
            new OutboxItem("jti-1", CompactToken: null, Unsigned: """{"header": {}, "claims": {}}"""));
        var logger = new CapturingLogger<PushDeliverySender>();
        var sender = new PushDeliverySender(
            handler.CreateClient(),
            outbox,
            ReachingTheTestReceiver,
            logger,
            TestInstruments.Create(),
            new QueuedEventSigner(new KeylessSigner(), new OptionsTransmitterIdentity(new SharedSignalsTransmitterOptions { Issuer = "https://tr.example.com" })));

        var outcome = await sender.SendPendingAsync(PushStream(), TestContext.Current.CancellationToken);

        Assert.Equal(new PushDeliveryPassOutcome(Delivered: 0, Rejected: 0), outcome);
        Assert.Empty(handler.Requests);
        Assert.Single(await outbox.PendingAsync("receiver-a", "s-1", null, TestContext.Current.CancellationToken));
        var written = Assert.Single(logger.Written);
        Assert.Equal(LogLevel.Error, written.Level);
        Assert.Equal(LogEvents.Transmitter.SetSigningFailed, written.Event.Id);
    }

    // A custodian that does not answer throws a cancellation nobody asked for: a signing failure, not a stop.
    [Fact]
    public async Task Push_ASigningTimeout_IsASigningFailureToo()
    {
        var outbox = await OutboxWithAsync(
            new OutboxItem("jti-1", CompactToken: null, Unsigned: """{"header": {}, "claims": {}}"""));
        var logger = new CapturingLogger<PushDeliverySender>();
        var sender = new PushDeliverySender(
            new StubHttpHandler().CreateClient(),
            outbox,
            ReachingTheTestReceiver,
            logger,
            TestInstruments.Create(),
            new QueuedEventSigner(new TimingOutSigner(), new OptionsTransmitterIdentity(new SharedSignalsTransmitterOptions { Issuer = "https://tr.example.com" })));

        await sender.SendPendingAsync(PushStream(), TestContext.Current.CancellationToken);

        Assert.Equal(LogEvents.Transmitter.SetSigningFailed, Assert.Single(logger.Written).Event.Id);
        Assert.Single(await outbox.PendingAsync("receiver-a", "s-1", null, TestContext.Current.CancellationToken));
    }

    // An item with neither form would fail every pass and hold every event behind it, so it is dropped.
    [Fact]
    public async Task Push_AnItemWithNothingToSend_IsDropped_AndThePassGoesOn()
    {
        var handler = new StubHttpHandler().Enqueue(HttpStatusCode.Accepted);
        var outbox = await OutboxWithAsync(
            new OutboxItem("jti-1", CompactToken: null),
            new OutboxItem("jti-2", "b.b.b"));
        var logger = new CapturingLogger<PushDeliverySender>();
        var sender = new PushDeliverySender(
            handler.CreateClient(), outbox, ReachingTheTestReceiver, logger, TestInstruments.Create(),
            TestQueuedEventSigner.Create());

        var outcome = await sender.SendPendingAsync(PushStream(), TestContext.Current.CancellationToken);

        Assert.Equal(new PushDeliveryPassOutcome(Delivered: 1, Rejected: 0), outcome);
        Assert.Equal(["b.b.b"], handler.Requests.Select(request => request.Body));
        Assert.Empty(await outbox.PendingAsync("receiver-a", "s-1", null, TestContext.Current.CancellationToken));
        var written = Assert.Single(logger.Written);
        Assert.Equal(LogLevel.Error, written.Level);
        Assert.Equal(LogEvents.Transmitter.UnsendableItemDropped, written.Event.Id);
    }

    [Fact]
    public async Task Poll_AnItemWithNothingToSend_IsDroppedRatherThanServed()
    {
        var outbox = await OutboxWithAsync(
            new OutboxItem("jti-1", CompactToken: null),
            new OutboxItem("jti-2", "b.b.b"));
        var logger = new CapturingLogger<PollEndpointHandler>();

        var response = await new PollEndpointHandler(logger, outbox, TestQueuedEventSigner.Create())
            .HandleAsync(PushStream(), new PollRequest(), TestContext.Current.CancellationToken);

        Assert.Equal(["jti-2"], response.Sets.Keys);
        Assert.Null(response.MoreAvailable);
        Assert.Equal(
            ["jti-2"],
            (await outbox.PendingAsync("receiver-a", "s-1", null, TestContext.Current.CancellationToken))
            .Select(item => item.JwtId));
        Assert.Equal(LogEvents.Transmitter.UnsendableItemDropped, Assert.Single(logger.Written).Event.Id);
    }

    [Fact]
    public async Task Poll_ASetThatCannotBeSigned_IsAnErrorAndTheQueueIsKept()
    {
        var outbox = await OutboxWithAsync(
            new OutboxItem("jti-1", CompactToken: null, Unsigned: """{"header": {}, "claims": {}}"""));
        var logger = new CapturingLogger<PollEndpointHandler>();
        var handler = new PollEndpointHandler(
            logger, outbox, new QueuedEventSigner(new KeylessSigner(), new OptionsTransmitterIdentity(new SharedSignalsTransmitterOptions { Issuer = "https://tr.example.com" })));

        await Assert.ThrowsAsync<InvalidOperationException>(() => handler.HandleAsync(
            PushStream(), new PollRequest(), TestContext.Current.CancellationToken));

        var written = Assert.Single(logger.Written);
        Assert.Equal(LogLevel.Error, written.Level);
        Assert.Equal(LogEvents.Transmitter.SetSigningFailed, written.Event.Id);
        Assert.Single(await outbox.PendingAsync("receiver-a", "s-1", null, TestContext.Current.CancellationToken));
    }

    // A queued SET is pushed under the issuer in force when it is sent (SSF 1.0 Section 4.1.6).
    [Fact]
    public async Task Push_ASetQueuedBeforeTheIssuerChanged_CarriesTheIssuerOfThatMoment()
    {
        var handler = new StubHttpHandler().Enqueue(HttpStatusCode.Accepted);
        var outbox = await OutboxWithAsync(new OutboxItem(
            "jti-1", CompactToken: null, Unsigned: """{"header": {}, "claims": {"iss": "https://first.example.com"}}"""));
        var signer = new IssuerNamingSigner();
        var sender = new PushDeliverySender(
            handler.CreateClient(),
            outbox,
            ReachingTheTestReceiver,
            NullLogger<PushDeliverySender>.Instance,
            TestInstruments.Create(),
            new QueuedEventSigner(signer, new SwitchableTransmitterIdentity("https://second.example.com")));

        await sender.SendPendingAsync(PushStream(), TestContext.Current.CancellationToken);

        Assert.Equal(["https://second.example.com"], handler.Requests.Select(request => request.Body));
    }

    // Signs as the issuer the SET carries, so the request body shows what was sent.
    private sealed class IssuerNamingSigner : Abblix.SecurityEvents.Abstractions.ISecurityEventTokenSigner
    {
        public Task<string> SignAsync(
            Abblix.SecurityEvents.SecurityEventToken token,
            CancellationToken cancellationToken = default)
            => Task.FromResult(token.Token.Payload.Issuer!);
    }

    private sealed class KeylessSigner : Abblix.SecurityEvents.Abstractions.ISecurityEventTokenSigner
    {
        public Task<string> SignAsync(
            Abblix.SecurityEvents.SecurityEventToken token,
            CancellationToken cancellationToken = default)
            => throw new InvalidOperationException("No signing key.");
    }

    private sealed class TimingOutSigner : Abblix.SecurityEvents.Abstractions.ISecurityEventTokenSigner
    {
        public Task<string> SignAsync(
            Abblix.SecurityEvents.SecurityEventToken token,
            CancellationToken cancellationToken = default)
            => throw new TaskCanceledException("The key custodian did not answer in time.");
    }

    // Nothing is lost: the events go out once the credential or grant is put right. Told apart from a refused
    // SET by event id, which a runbook keys on.
    [Fact]
    public async Task Push_BadRequestAboutTheTransmitter_SaysSoAndHoldsTheQueue()
    {
        var handler = new StubHttpHandler().Enqueue(
            HttpStatusCode.BadRequest,
            $$"""{"err": "{{DeliveryErrorCodes.AccessDenied}}", "description": "no grant for this stream"}""");
        var outbox = await OutboxWithAsync(new OutboxItem("jti-1", "a.a.a"));
        var logger = new CapturingLogger<PushDeliverySender>();

        var sender = new PushDeliverySender(handler.CreateClient(), outbox, ReachingTheTestReceiver, logger, TestInstruments.Create(), TestQueuedEventSigner.Create());
        await sender.SendPendingAsync(PushStream(), TestContext.Current.CancellationToken);

        var written = Assert.Single(logger.Written);
        Assert.Equal(LogLevel.Warning, written.Level);
        Assert.Equal(LogEvents.Transmitter.ReceiverObjected, written.Event.Id);
        Assert.Contains("no grant for this stream", written.Text, StringComparison.Ordinal);

        // The event is still owed to the receiver, so it stays queued.
        Assert.Single(await outbox.PendingAsync("receiver-a", "s-1", null, TestContext.Current.CancellationToken));
    }

    // RFC 8935 Section 2.3 puts no bound on the receiver's text, and a plain-text sink would write a newline
    // in it as a forged log entry.
    [Fact]
    public async Task Push_BadRequest_NeitherLetsTheReceiverWriteALineNorRunAway()
    {
        var forged = "bad\\n2026-08-23 warn: a line the receiver wrote itself" + new string('x', 5000);
        var handler = new StubHttpHandler().Enqueue(
            HttpStatusCode.BadRequest,
            $$"""{"err": "invalid_request", "description": "{{forged}}"}""");
        var outbox = await OutboxWithAsync(new OutboxItem("jti-1", "a.a.a"));
        var logger = new CapturingLogger<PushDeliverySender>();

        var sender = new PushDeliverySender(handler.CreateClient(), outbox, ReachingTheTestReceiver, logger, TestInstruments.Create(), TestQueuedEventSigner.Create());
        await sender.SendPendingAsync(PushStream(), TestContext.Current.CancellationToken);

        var written = Assert.Single(logger.Written).Text;

        Assert.DoesNotContain('\n', written);
        Assert.DoesNotContain('\r', written);
        Assert.True(written.Length < 600, $"the line grew to {written.Length} characters");

        // The control: the beginning of what the receiver said survives, so the bound above is not
        // satisfied by dropping the description altogether.
        Assert.Contains("bad", written, StringComparison.Ordinal);
    }

    // An error code outside the registry is any text the receiver chose.
    [Fact]
    public async Task Push_BadRequest_WritesTheErrorCodeOnOneLineAndCutShort()
    {
        var code = "code\\r\\nsecond line" + new string('x', 5000);
        var handler = new StubHttpHandler().Enqueue(
            HttpStatusCode.BadRequest, $$"""{"err": "{{code}}", "description": "-"}""");
        var outbox = await OutboxWithAsync(new OutboxItem("jti-1", "a.a.a"));
        var logger = new CapturingLogger<PushDeliverySender>();

        var sender = new PushDeliverySender(
            handler.CreateClient(),
            outbox,
            ReachingTheTestReceiver,
            logger,
            TestInstruments.Create(),
            TestQueuedEventSigner.Create());
        await sender.SendPendingAsync(PushStream(), TestContext.Current.CancellationToken);

        var written = Assert.Single(logger.Written).Text;
        Assert.DoesNotContain(written, char.IsControl);
        Assert.True(written.Length < 600, $"the line grew to {written.Length} characters");
        Assert.Contains("second line", written, StringComparison.Ordinal);
    }

    // Control: a sender logging on every pass would satisfy the refusal tests while burying the refusals.
    [Fact]
    public async Task Push_Accepted_WritesNothing()
    {
        var handler = new StubHttpHandler().Enqueue(HttpStatusCode.Accepted);
        var outbox = await OutboxWithAsync(new OutboxItem("jti-1", "a.a.a"));
        var logger = new CapturingLogger<PushDeliverySender>();

        var sender = new PushDeliverySender(handler.CreateClient(), outbox, ReachingTheTestReceiver, logger, TestInstruments.Create(), TestQueuedEventSigner.Create());
        await sender.SendPendingAsync(PushStream(), TestContext.Current.CancellationToken);

        Assert.Empty(logger.Written);
    }

    // Keeps level and id too: a wrong one renders the same sentence while the line reaches nobody.
    private sealed class CapturingLogger<T> : ILogger<T>
    {
        public List<(LogLevel Level, EventId Event, string Text)> Written { get; } = [];

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter)
            => Written.Add((logLevel, eventId, formatter(state, exception)));
    }

    // RFC 8935 Section 4: a retransmission can succeed "if the SET Transmitter refreshes expired credentials
    // prior to retransmission", so the event stays queued.
    [Theory]
    [InlineData(DeliveryErrorCodes.AuthenticationFailed)]
    [InlineData(DeliveryErrorCodes.AccessDenied)]
    public async Task Push_BadRequestAboutTheTransmitter_KeepsTheEventQueued(string errorCode)
    {
        var handler = new StubHttpHandler()
            .Enqueue(HttpStatusCode.BadRequest, $$"""{"err": "{{errorCode}}", "description": "-"}""");
        var outbox = await OutboxWithAsync(
            new OutboxItem("jti-1", "a.a.a"),
            new OutboxItem("jti-2", "b.b.b"));
        var sender = new PushDeliverySender(handler.CreateClient(), outbox, ReachingTheTestReceiver, NullLogger<PushDeliverySender>.Instance, TestInstruments.Create(), TestQueuedEventSigner.Create());

        var outcome = await sender.SendPendingAsync(PushStream(), TestContext.Current.CancellationToken);

        // Nothing delivered, nothing dropped, and the pass stopped rather than spending the queue on a receiver
        // that is refusing this transmitter for a reason a deployment can fix.
        Assert.Equal(new PushDeliveryPassOutcome(Delivered: 0, Rejected: 0), outcome);
        Assert.Equal(
            ["jti-1", "jti-2"],
            (await outbox.PendingAsync("receiver-a", "s-1", null, TestContext.Current.CancellationToken))
            .Select(item => item.JwtId));
    }

    // An unreadable 400 is final, or a receiver answering with an error page would hold the queue head forever.
    [Theory]
    [InlineData("not json at all", MediaTypeNames.Text.Html)]
    [InlineData("""{"err": "something_the_registry_does_not_have", "description": "-"}""",
        MediaTypeNames.Application.Json)]
    public async Task Push_BadRequestWithoutAReadableVerdict_DropsTheEvent(string body, string mediaType)
    {
        var handler = new StubHttpHandler().Enqueue(HttpStatusCode.BadRequest, body, mediaType);
        var outbox = await OutboxWithAsync(new OutboxItem("jti-1", "a.a.a"));
        var sender = new PushDeliverySender(handler.CreateClient(), outbox, ReachingTheTestReceiver, NullLogger<PushDeliverySender>.Instance, TestInstruments.Create(), TestQueuedEventSigner.Create());

        var outcome = await sender.SendPendingAsync(PushStream(), TestContext.Current.CancellationToken);

        Assert.Equal(new PushDeliveryPassOutcome(Delivered: 0, Rejected: 1), outcome);
        Assert.Empty(await outbox.PendingAsync("receiver-a", "s-1", null, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Push_PausedStream_CarriesOnlyTheStatusAnnouncement()
    {
        // Holding is the pause's meaning (SSF 1.0 Section 8.1.2.1); the announcement is what
        // Section 8.1.5 still owes the receiver after the stop.
        var handler = new StubHttpHandler().Enqueue(HttpStatusCode.Accepted);
        var outbox = await OutboxWithAsync(
            new OutboxItem("jti-1", "a.a.a"),
            new OutboxItem("jti-2", "b.b.b", IsStatusAnnouncement: true));
        var sender = new PushDeliverySender(handler.CreateClient(), outbox, ReachingTheTestReceiver, NullLogger<PushDeliverySender>.Instance, TestInstruments.Create(), TestQueuedEventSigner.Create());

        var outcome = await sender.SendPendingAsync(
            PushStream(StreamStatuses.Paused), TestContext.Current.CancellationToken);

        Assert.Equal(new PushDeliveryPassOutcome(Delivered: 1, Rejected: 0), outcome);
        Assert.Equal("b.b.b", Assert.Single(handler.Requests).Body);
        var held = Assert.Single(await outbox.PendingAsync("receiver-a", "s-1", null, TestContext.Current.CancellationToken));
        Assert.Equal("jti-1", held.JwtId);
    }

    [Fact]
    public async Task Poll_ReleasesAcknowledgedAndErrored_AndPages()
    {
        var outbox = await OutboxWithAsync(
            new OutboxItem("jti-1", "a.a.a"),
            new OutboxItem("jti-2", "b.b.b"),
            new OutboxItem("jti-3", "c.c.c"));
        var handler = new PollEndpointHandler(NullLogger<PollEndpointHandler>.Instance, outbox, TestQueuedEventSigner.Create());

        var response = await handler.HandleAsync(
            PushStream(),
            new PollRequest
            {
                Acknowledged = ["jti-1"],
                Errors = new Dictionary<string, DeliveryError>
                {
                    ["jti-2"] = new(DeliveryErrorCodes.InvalidRequest, "unreadable"),
                },
                MaxEvents = 5,
            },
            TestContext.Current.CancellationToken);

        // Both the acknowledgement and the error report release retention (RFC 8936
        // Section 2.2): only the third SET remains, and it is what the response carries.
        Assert.Equal(["jti-3"], response.Sets.Keys);
        Assert.Null(response.MoreAvailable);
    }

    [Fact]
    public async Task Poll_AckOnly_AnswersTheEmptySetsObject_AndPaginationSignalsMore()
    {
        var outbox = await OutboxWithAsync(
            new OutboxItem("jti-1", "a.a.a"),
            new OutboxItem("jti-2", "b.b.b"));
        var handler = new PollEndpointHandler(NullLogger<PollEndpointHandler>.Instance, outbox, TestQueuedEventSigner.Create());

        var ackOnly = await handler.HandleAsync(
            PushStream(), new PollRequest { MaxEvents = 0 }, TestContext.Current.CancellationToken);
        Assert.Empty(ackOnly.Sets);
        Assert.Null(ackOnly.MoreAvailable);

        var page = await handler.HandleAsync(
            PushStream(), new PollRequest { MaxEvents = 1 }, TestContext.Current.CancellationToken);
        Assert.Equal(["jti-1"], page.Sets.Keys);
        Assert.True(page.MoreAvailable);
    }

    [Fact]
    public async Task Poll_PausedStream_ServesOnlyTheStatusAnnouncement()
    {
        var outbox = await OutboxWithAsync(
            new OutboxItem("jti-1", "a.a.a"),
            new OutboxItem("jti-2", "b.b.b", IsStatusAnnouncement: true));
        var handler = new PollEndpointHandler(NullLogger<PollEndpointHandler>.Instance, outbox, TestQueuedEventSigner.Create());

        var response = await handler.HandleAsync(
            PushStream(StreamStatuses.Paused), new PollRequest(), TestContext.Current.CancellationToken);

        Assert.Equal(["jti-2"], response.Sets.Keys);
        Assert.Null(response.MoreAvailable);
    }

    [Fact]
    public async Task Poll_ServesAQueuedEvent_Signed()
    {
        var ct = TestContext.Current.CancellationToken;
        var store = new InMemoryStreamStore();
        var stream = PushStream();
        Assert.True(await store.TryCreateAsync(stream, ct));
        var outbox = new InMemoryEventOutbox();
        var dispatcher = new EventDispatcher(
            NullLogger<EventDispatcher>.Instance,
            store,
            outbox,
            new OptionsTransmitterIdentity(new SharedSignalsTransmitterOptions { Issuer = "https://tr.example.com" }),
            TestInstruments.Create());
        await dispatcher.DispatchToStreamAsync(
            stream,
            new SecurityEventDescriptor
            {
                EventType = Events.SharedSignalsEventTypes.StreamUpdated,
                Subject = new SecurityEvents.Subjects.OpaqueSubject("s-1"),
                Payload = new Events.StreamUpdatedEventPayload { Status = StreamStatuses.Enabled },
            },
            cancellationToken: ct);

        var response = await new PollEndpointHandler(NullLogger<PollEndpointHandler>.Instance, outbox, TestQueuedEventSigner.Create())
            .HandleAsync(stream, new PollRequest(), ct);

        var (jwtId, token) = Assert.Single(response.Sets);
        Assert.Equal($"signed.{jwtId}", token);
    }

    [Fact]
    public async Task TransmitterInitiatedDisable_DropsTheQueue_ButTheAnnouncementSurvives()
    {
        // Section 8.1.5: held events die with the disable; the stream-updated announcement is queued after the
        // drop and marked to travel over the stopped stream.
        var store = new InMemoryStreamStore();
        var stream = PushStream();
        Assert.True(await store.TryCreateAsync(stream, TestContext.Current.CancellationToken));

        var outbox = await OutboxWithAsync(new OutboxItem("jti-held", "h.h.h"));
        var options = new SharedSignalsTransmitterOptions { Issuer = "https://tr.example.com" };
        var dispatcher = new EventDispatcher(
            NullLogger<EventDispatcher>.Instance, store, outbox, new OptionsTransmitterIdentity(options), TestInstruments.Create());
        var service = new StreamManagementService(
            store, outbox, dispatcher, options, PolicyFor(options), PollEndpointsOf(options));

        Assert.True(await service.ChangeStreamStatusAsync(
            "receiver-a", "s-1", StreamStatuses.Disabled, "maintenance",
            TestContext.Current.CancellationToken));

        var remaining = Assert.Single(
            await outbox.PendingAsync("receiver-a", "s-1", null, TestContext.Current.CancellationToken));
        Assert.True(remaining.IsStatusAnnouncement);
        Assert.NotEqual("jti-held", remaining.JwtId);
        Assert.Equal(
            StreamStatuses.Disabled,
            (await store.FindAsync("receiver-a", "s-1", TestContext.Current.CancellationToken))!.Status);
    }

    // A fake resolver: a live DNS lookup for a name nobody owns would make the tests measure the network.
    private static ReceiverAddressPolicy PolicyFor(SharedSignalsTransmitterOptions options)
        => new(options, (_, _) => Task.FromResult<System.Net.IPAddress[]>(
            [System.Net.IPAddress.Parse("93.184.216.34")]));
    private static PollEndpointLocator PollEndpointsOf(SharedSignalsTransmitterOptions options)
        => new(options, new TransmitterRoutes(), new OptionsTransmitterIdentity(options));
}
