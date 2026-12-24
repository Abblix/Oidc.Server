// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Buffers.Text;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.Diagnostics.Metrics;
using System.Net;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Abblix.Jwt;
using Abblix.SecurityEvents.Abstractions;
using Abblix.SecurityEvents.Delivery;
using Abblix.SecurityEvents.Infrastructure;
using Abblix.SecurityEvents.MinimalApi;
using Abblix.SecurityEvents.Subjects;
using Abblix.SecurityEvents.Validation;
using Abblix.SharedSignals.Events;
using Abblix.SharedSignals.Infrastructure;
using Abblix.SharedSignals.MinimalApi;
using Abblix.SharedSignals.Model;
using Abblix.SharedSignals.Model.Delivery;
using Abblix.SharedSignals.Receiver.SecurityEvent;
using Abblix.SharedSignals.Telemetry;
using Abblix.SharedSignals.Transmitter;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using Xunit;

namespace Abblix.SharedSignals.E2E.Tests;

public sealed class SharedSignalsEndToEndTests : IAsyncLifetime
{
    private const string TransmitterIssuer = "https://tr.example.com";
    private const string ReceiverId = "receiver-e2e";
    private const string PushEndpoint = "https://receiver.example.com/events";
    private const string MembershipChanged = "https://tenant.example.com/events/membership-changed";

    private readonly JsonWebKey _key =
        JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256);

    private readonly RecordingSink _sink = new();

    // One clock for both hosts, so the receiver judges a token's issue time against the time the transmitter
    // keeps. It starts at the present and moves only when a test moves it.
    private readonly FakeTimeProvider _clock = new(TimeProvider.System.GetUtcNow());

    private WebApplication _transmitter = null!;
    private WebApplication _receiver = null!;

    public async ValueTask InitializeAsync()
    {
        _transmitter = await StartTransmitterAsync();
        _receiver = await StartReceiverAsync();
    }

    public async ValueTask DisposeAsync()
    {
        await _receiver.DisposeAsync();
        await _transmitter.DisposeAsync();
    }

    [Fact]
    public async Task AnEventQueuedLongerThanTheIssuedAtTolerance_IsStillDelivered()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var management = await DiscoverAndCreatePushStreamAsync(cancellationToken);
        var stream = management.Created;
        Assert.True(await management.Client.AddSubjectAsync(
            new AddSubjectRequest { StreamId = stream.StreamId, Subject = Jdoe() },
            cancellationToken));
        Assert.True(await management.Client.RequestVerificationAsync(
            new VerificationRequest { StreamId = stream.StreamId, State = "stale" },
            cancellationToken));

        _clock.Advance(new SecurityEventTokenValidationOptions().IssuedAtTolerance + TimeSpan.FromMinutes(1));

        Assert.Equal(
            new PushDeliveryPassOutcome(Delivered: 1, Rejected: 0),
            await DrainPushAsync(stream.StreamId, cancellationToken));
        Assert.Single(_sink.Consumed);
    }

    [Fact]
    public async Task DiscoveryToPushDelivery_CarriesAVerifiedEvent_AndARedeliveryIsAcknowledged()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var management = await DiscoverAndCreatePushStreamAsync(cancellationToken);
        var stream = management.Created;

        Assert.True(await management.Client.AddSubjectAsync(
            new AddSubjectRequest { StreamId = stream.StreamId, Subject = Jdoe() },
            cancellationToken));
        Assert.True(await management.Client.RequestVerificationAsync(
            new VerificationRequest { StreamId = stream.StreamId, State = "e2e-state" },
            cancellationToken));

        Assert.Equal(1, (await DrainPushAsync(stream.StreamId, cancellationToken)).Delivered);

        var verification = Assert.Single(_sink.Consumed);
        Assert.Equal(
            stream.StreamId,
            Assert.IsType<OpaqueSubject>(verification.Token.GetSubjectId()).Id);
        Assert.Equal(
            "e2e-state",
            Assert.IsType<VerificationEventPayload>(
                verification.EventPayloads![SharedSignalsEventTypes.Verification]).State);

        var dispatcher = _transmitter.Services.GetRequiredService<EventDispatcher>();
        Assert.Equal(1, (await dispatcher.DispatchAsync(
            new SecurityEventDescriptor { EventType = MembershipChanged, Subject = Jdoe() },
            cancellationToken)).Reached);

        // Captured before draining, so the exact same SET can be redelivered afterwards.
        var outbox = _transmitter.Services.GetRequiredService<IEventOutbox>();
        var minted = Assert.Single(
            await outbox.PendingAsync(ReceiverId, stream.StreamId, null, cancellationToken));

        Assert.Equal(1, (await DrainPushAsync(stream.StreamId, cancellationToken)).Delivered);
        Assert.Equal(2, _sink.Consumed.Count);

        // RFC 8935 Section 2 lets the transmitter redeliver and has the receiver answer as if unseen: the
        // repeat earns a 202 and reaches the sink again, whose contract is idempotency.
        await outbox.EnqueueAsync(ReceiverId, stream.StreamId, minted, cancellationToken);
        Assert.Equal(1, (await DrainPushAsync(stream.StreamId, cancellationToken)).Delivered);
        Assert.Equal(3, _sink.Consumed.Count);
    }

    // Attributes must come from the documented set: nothing names a stream, a receiver's address or a subject.
    [Fact]
    public async Task ARunningTransmitter_RecordsEachInstrument_WithAdmittedAttributesOnly()
    {
        var cancellationToken = TestContext.Current.CancellationToken;

        // The spans of this test are the ones under its own trace: the suites beside it record into the same source
        using var trace = new Activity(nameof(ARunningTransmitter_RecordsEachInstrument_WithAdmittedAttributesOnly))
            .Start();
        var spans = new ConcurrentQueue<Activity>();
        using var activityListener = new ActivityListener
        {
            ShouldListenTo = source => source.Name == SharedSignalsTelemetry.SourceName,
            Sample = (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.AllDataAndRecorded,
            ActivityStopped = span =>
            {
                if (span.TraceId == trace.TraceId)
                    spans.Enqueue(span);
            },
        };
        ActivitySource.AddActivityListener(activityListener);

        var meters = _transmitter.Services.GetRequiredService<IMeterFactory>();
        var measurements = new ConcurrentQueue<(string Instrument, KeyValuePair<string, object?>[] Tags)>();
        using var meterListener = new MeterListener();
        meterListener.InstrumentPublished = (instrument, listener) =>
        {
            if (instrument.Meter.Scope == meters && instrument.Meter.Name == SharedSignalsTelemetry.SourceName)
                listener.EnableMeasurementEvents(instrument);
        };
        meterListener.SetMeasurementEventCallback<long>(
            (instrument, _, tags, _) => measurements.Enqueue((instrument.Name, tags.ToArray())));
        meterListener.SetMeasurementEventCallback<double>(
            (instrument, _, tags, _) => measurements.Enqueue((instrument.Name, tags.ToArray())));
        meterListener.Start();

        var management = await DiscoverAndCreatePushStreamAsync(cancellationToken);
        Assert.True(await management.Client.AddSubjectAsync(
            new AddSubjectRequest { StreamId = management.Created.StreamId, Subject = Jdoe() },
            cancellationToken));
        Assert.Equal(1, (await _transmitter.Services.GetRequiredService<EventDispatcher>().DispatchAsync(
            new SecurityEventDescriptor { EventType = MembershipChanged, Subject = Jdoe() },
            cancellationToken)).Reached);
        Assert.Equal(1, (await DrainPushAsync(management.Created.StreamId, cancellationToken)).Delivered);

        Assert.Equal(
            ConstantsOf(typeof(SharedSignalsMetrics)).Order(),
            measurements.Select(measurement => measurement.Instrument).Distinct().Order());
        Assert.Contains(spans, span => span.OperationName == SharedSignalsTelemetry.TransmitSpan);
        Assert.Contains(spans, span => span.OperationName == SharedSignalsTelemetry.PushSpan);

        var tags = measurements
            .SelectMany(measurement => measurement.Tags)
            .Concat(spans.SelectMany(span => span.TagObjects))
            .ToArray();
        Assert.Contains(tags, tag => tag.Key == SharedSignalsTags.EventType);
        Assert.Contains(tags, tag => tag.Key == SharedSignalsTags.PushOutcome);
        Assert.All(tags, tag => Assert.True(IsAdmitted(tag), $"{tag.Key}={tag.Value} is not admitted"));
    }

    private static bool IsAdmitted(KeyValuePair<string, object?> tag) => tag.Key switch
    {
        SharedSignalsTags.EventType => tag.Value is MembershipChanged
            or SharedSignalsEventTypes.Verification
            or SharedSignalsEventTypes.StreamUpdated,
        SharedSignalsTags.PushOutcome => ConstantsOf(typeof(PushDeliveryOutcomes)).Contains(tag.Value),

        // This transmitter answers as one issuer, so nothing it records names a tenant
        SharedSignalsTags.Tenant => false,
        SharedSignalsTags.ErrorType => tag.Value is string name && IsExceptionType(name),
        _ => false,
    };

    private static bool IsExceptionType(string name) => AppDomain.CurrentDomain.GetAssemblies()
        .Select(assembly => assembly.GetType(name))
        .Any(type => type is not null && typeof(Exception).IsAssignableFrom(type));

    private static string[] ConstantsOf(Type type) =>
    [
        .. type.GetFields(BindingFlags.Public | BindingFlags.Static)
            .Where(field => field.IsLiteral)
            .Select(field => (string)field.GetRawConstantValue()!),
    ];

    // RFC 8935 section 2.4: a SET that cannot be parsed is answered with 400 "invalid_request"
    [Fact]
    [SuppressMessage("Security", "S5542:Encryption algorithms should be used with secure mode and padding scheme",
        Justification = "A signature, not encryption: RS256 is RSASSA-PKCS1-v1_5 by RFC 7518 Section 3.3.")]
    public async Task APushedEventWithoutAName_IsAnsweredWithInvalidRequest()
    {
        var claims = new JsonObject
        {
            [JwtClaimTypes.Issuer] = TransmitterIssuer,
            [JwtClaimTypes.Audience] = ReceiverId,
            [JwtClaimTypes.IssuedAt] = TimeProvider.System.GetUtcNow().ToUnixTimeSeconds(),
            [IanaClaimTypes.Jti] = "jti-1",
            [IanaClaimTypes.Events] = new JsonObject { [string.Empty] = new JsonObject() },
        };
        var signed = $"{Encoded("""{"alg":"RS256","typ":"secevent+jwt"}""")}.{Encoded(claims.ToJsonString())}";
        using var rsa = ((RsaJsonWebKey)_key).ToRsa();
        var signature = Base64Url.EncodeToString(
            rsa.SignData(Encoding.ASCII.GetBytes(signed), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));

        using var response = await _receiver.GetTestClient().PostAsync(
            "/events",
            new StringContent($"{signed}.{signature}", null, SecurityEventTokenMediaTypes.SecurityEventToken),
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        var body = JsonNode.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))!;
        Assert.Equal(
            DeliveryErrorCodes.InvalidRequest, body[DeliveryError.ParameterNames.Error]!.GetValue<string>());
        Assert.Empty(_sink.Consumed);

        static string Encoded(string json) => Base64Url.EncodeToString(Encoding.UTF8.GetBytes(json));
    }

    [Fact]
    public async Task PollLifecycle_SwitchesDelivery_HoldsAcrossAPause_AndEndsWithDeletion()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var management = await DiscoverAndCreatePushStreamAsync(cancellationToken);
        var streamId = management.Created.StreamId;
        var client = management.Client;

        Assert.True(await client.AddSubjectAsync(
            new AddSubjectRequest { StreamId = streamId, Subject = Jdoe() }, cancellationToken));

        // The receiver proposes poll with the bare method - the endpoint URL is the
        // transmitter's to supply, and the update answers with it.
        var updated = await client.UpdateAsync(
            new UpdateStreamRequest { StreamId = streamId, Delivery = new PollDeliveryMethod() },
            cancellationToken);
        var poll = Assert.IsType<PollDeliveryMethod>(updated!.Delivery);
        Assert.NotNull(poll.EndpointUrl);

        var dispatcher = _transmitter.Services.GetRequiredService<EventDispatcher>();
        var pollClient = new PollClient(_transmitter.GetTestClient());

        Assert.Equal(1, (await dispatcher.DispatchAsync(
            new SecurityEventDescriptor { EventType = MembershipChanged, Subject = Jdoe() },
            cancellationToken)).Reached);

        var page = await pollClient.PollAsync(poll, new PollRequest(), cancellationToken);
        var jwtId = Assert.Single(page.Sets).Key;

        // Acknowledging releases retention; the next poll is empty.
        var afterAcknowledge = await pollClient.PollAsync(
            poll, new PollRequest { Acknowledged = [jwtId] }, cancellationToken);
        Assert.Empty(afterAcknowledge.Sets);

        // Paused holds: the event waits invisible until the receiver enables the stream again.
        await client.UpdateStatusAsync(
            new StreamStatus { StreamId = streamId, Status = StreamStatuses.Paused },
            cancellationToken);
        Assert.Equal(1, (await dispatcher.DispatchAsync(
            new SecurityEventDescriptor { EventType = MembershipChanged, Subject = Jdoe() },
            cancellationToken)).Reached);
        Assert.Empty((await pollClient.PollAsync(poll, new PollRequest(), cancellationToken)).Sets);

        await client.UpdateStatusAsync(
            new StreamStatus { StreamId = streamId, Status = StreamStatuses.Enabled },
            cancellationToken);
        Assert.Single((await pollClient.PollAsync(poll, new PollRequest(), cancellationToken)).Sets);

        await client.DeleteAsync(streamId, cancellationToken);
        Assert.Null(await client.GetAsync(streamId, cancellationToken));
    }

    [Fact]
    public async Task ManagementSurface_ReplacesTheStream_ReadsItsStatus_AndSubjectRemovalStopsMatching()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var management = await DiscoverAndCreatePushStreamAsync(cancellationToken);
        var streamId = management.Created.StreamId;
        var client = management.Client;

        // The status read (SSF 1.0 Section 8.1.2.1): a fresh stream answers enabled, an unknown
        // stream answers nothing rather than someone else's status.
        var status = await client.GetStatusAsync(streamId, cancellationToken);
        Assert.Equal(StreamStatuses.Enabled, status!.Status);
        Assert.Null(await client.GetStatusAsync("no-such-stream", cancellationToken));

        Assert.True(await client.AddSubjectAsync(
            new AddSubjectRequest { StreamId = streamId, Subject = Jdoe() }, cancellationToken));

        // The PUT replacement (SSF 1.0 Section 8.1.1.4) carries the full receiver-supplied set,
        // and the answer is the whole configuration with the transmitter's delivery answer in it.
        var replaced = await client.ReplaceAsync(
            new UpdateStreamRequest
            {
                StreamId = streamId,
                EventsRequested = [MembershipChanged],
                Delivery = new PollDeliveryMethod(),
            },
            cancellationToken);
        Assert.NotNull(Assert.IsType<PollDeliveryMethod>(replaced!.Delivery).EndpointUrl);
        Assert.Equal([MembershipChanged], replaced.EventsDelivered);

        // The subject survived the replacement: the event still fans out to this stream.
        var dispatcher = _transmitter.Services.GetRequiredService<EventDispatcher>();
        Assert.Equal(1, (await dispatcher.DispatchAsync(
            new SecurityEventDescriptor { EventType = MembershipChanged, Subject = Jdoe() },
            cancellationToken)).Reached);

        // Removal's CONSEQUENCE, not its status code: the same event now matches no stream.
        Assert.True(await client.RemoveSubjectAsync(
            new RemoveSubjectRequest { StreamId = streamId, Subject = Jdoe() }, cancellationToken));
        var afterRemoval = await dispatcher.DispatchAsync(
            new SecurityEventDescriptor { EventType = MembershipChanged, Subject = Jdoe() },
            cancellationToken);
        Assert.Equal(0, afterRemoval.Reached);
        Assert.Empty(afterRemoval.NotReached);
    }

    [Fact]
    public async Task ASubjectRepeatingANestedMember_IsAddedMatchedAndRemovedLikeAnyOther()
    {
        // JSON allows a member to be repeated, and a Complex Subject may carry members this package does not read
        var cancellationToken = TestContext.Current.CancellationToken;
        var management = await DiscoverAndCreatePushStreamAsync(cancellationToken);
        var streamId = management.Created.StreamId;
        var client = management.Client;
        var dispatcher = _transmitter.Services.GetRequiredService<EventDispatcher>();
        var subject = WorkloadSubject("""{"key":1,"key":2}""");

        Assert.True(await client.AddSubjectAsync(
            new AddSubjectRequest { StreamId = streamId, Subject = subject }, cancellationToken));
        Assert.True(await client.AddSubjectAsync(
            new AddSubjectRequest { StreamId = streamId, Subject = subject }, cancellationToken));

        Assert.Equal(1, await ReachedAsync(subject));
        Assert.Equal(0, await ReachedAsync(WorkloadSubject("""{"key":2}""")));

        Assert.True(await client.RemoveSubjectAsync(
            new RemoveSubjectRequest { StreamId = streamId, Subject = subject }, cancellationToken));
        Assert.Equal(0, await ReachedAsync(subject));

        async Task<int> ReachedAsync(SubjectIdentifier eventSubject)
        {
            var dispatched = await dispatcher.DispatchAsync(
                new SecurityEventDescriptor { EventType = MembershipChanged, Subject = eventSubject },
                cancellationToken);
            Assert.Empty(dispatched.NotReached);
            return dispatched.Reached;
        }
    }

    private static ComplexSubject WorkloadSubject(string workload) => new()
    {
        User = Jdoe(),
        AdditionalMembers = new Dictionary<string, JsonElement> { ["workload"] = JsonElement.Parse(workload) },
    };

    [Fact]
    public async Task GatewayFrontedTransmitter_SuppressesWellKnown_AndServesTheDocumentOnItsOwnRoute()
    {
        // Behind a rewriting proxy the gateway answers the canonical well-known address, the app serves the
        // document on an internal route, and the document advertises the EXTERNAL prefix.
        var cancellationToken = TestContext.Current.CancellationToken;
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Services.AddSecurityEvents(options =>
            options.SigningKeySource = _ => Task.FromResult(_key));
        builder.Services.AddSharedSignalsTransmitter(new SharedSignalsTransmitterOptions
        {
            Issuer = TransmitterIssuer,
            EventsSupported = [MembershipChanged],
        });
        builder.Services.AddSingleton(new SharedSignalsEndpointOptions
        {
            ReceiverIdSelector = _ => ReceiverId,
            MapWellKnownConfiguration = false,
            ManagementPrefix = "/internal/ssf",
            AdvertisedPrefix = "/api/ssf",
            ConfigurationDocumentRoute = "/internal/ssf-config",
        });

        await using var app = builder.Build();
        app.MapSharedSignalsTransmitterEndpoints();
        app.MapSharedSignalsConfigurationDocument();
        await app.StartAsync(cancellationToken);

        var http = app.GetTestClient();

        // The canonical address is deliberately silent here - the gateway in front owns it.
        using var wellKnown = await http.GetAsync("/.well-known/ssf-configuration", cancellationToken);
        Assert.Equal(HttpStatusCode.NotFound, wellKnown.StatusCode);

        // The receiver's client reads the internal route through its explicit-address overload,
        // and the identity check still binds the document to the issuer.
        var metadata = await new TransmitterConfigurationClient(http).GetAsync(
            new Uri(TransmitterIssuer),
            new Uri($"{TransmitterIssuer}/internal/ssf-config"),
            cancellationToken);

        Assert.Equal(TransmitterIssuer, metadata.Issuer);
        Assert.StartsWith(
            $"{TransmitterIssuer}/api/ssf/",
            metadata.ConfigurationEndpoint!.AbsoluteUri);

        using var streams = await http.GetAsync("/internal/ssf/stream", cancellationToken);
        Assert.Equal(HttpStatusCode.OK, streams.StatusCode);
    }

    private sealed record ManagementSurface(StreamManagementClient Client, StreamConfiguration Created);

    // A second create is asserted here too: it must answer 409.
    private async Task<ManagementSurface> DiscoverAndCreatePushStreamAsync(
        CancellationToken cancellationToken)
    {
        var transmitterClient = _transmitter.GetTestClient();

        var metadata = await new TransmitterConfigurationClient(transmitterClient)
            .GetAsync(new Uri(TransmitterIssuer), cancellationToken);
        Assert.Equal(TransmitterIssuer, metadata.Issuer);

        var client = new StreamManagementClient(transmitterClient, metadata);
        var created = await client.CreateAsync(
            new CreateStreamRequest
            {
                EventsRequested = [MembershipChanged],
                Delivery = new PushDeliveryMethod(new Uri(PushEndpoint)),
            },
            cancellationToken);

        Assert.NotNull(created);
        Assert.Equal([MembershipChanged], created.EventsDelivered);
        Assert.Null(await client.CreateAsync(new CreateStreamRequest(), cancellationToken));

        return new ManagementSurface(client, created);
    }

    private async Task<PushDeliveryPassOutcome> DrainPushAsync(
        string streamId,
        CancellationToken cancellationToken)
    {
        var store = _transmitter.Services.GetRequiredService<IStreamStore>();
        var stream = await store.FindAsync(ReceiverId, streamId, cancellationToken);

        var sender = new PushDeliverySender(
            _receiver.GetTestClient(),
            _transmitter.Services.GetRequiredService<IEventOutbox>(),
            _transmitter.Services.GetRequiredService<ReceiverAddressPolicy>(), NullLogger<PushDeliverySender>.Instance,
            _transmitter.Services.GetRequiredService<SharedSignalsInstruments>(),
            _transmitter.Services.GetRequiredService<QueuedEventSigner>());

        return await sender.SendPendingAsync(stream!, cancellationToken);
    }

    private async Task<WebApplication> StartTransmitterAsync()
    {
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Services.AddSingleton<TimeProvider>(_clock);
        builder.Services.AddSecurityEvents(options =>
            options.SigningKeySource = _ => Task.FromResult(_key));
        builder.Services.AddSharedSignalsTransmitter(new SharedSignalsTransmitterOptions
        {
            Issuer = TransmitterIssuer,
            EventsSupported = [MembershipChanged],
            PollEndpointFactory = streamId => new Uri($"{TransmitterIssuer}/ssf/poll/{streamId}"),

            // The receiver in this suite is a test server rather than a host on the network, so the address
            // policy is told about it the way an operator tells it about a receiver of its own.
            AllowedReceiverAddresses = [new Uri(PushEndpoint)],
        });

        // The test host's stand-in for authentication: every request is the one receiver. A
        // real deployment authenticates and attaches authorization to the returned group.
        builder.Services.AddSingleton(new SharedSignalsEndpointOptions
        {
            ReceiverIdSelector = _ => ReceiverId,
        });

        var app = builder.Build();
        app.MapSharedSignalsTransmitterEndpoints();
        await app.StartAsync(TestContext.Current.CancellationToken);
        return app;
    }

    private async Task<WebApplication> StartReceiverAsync()
    {
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Services.AddSingleton<TimeProvider>(_clock);
        builder.Services.AddSingleton<IIssuerKeyResolver>(new FixedKeyResolver(_key));
        builder.Services.AddSecurityEvents(options =>
            options.Events.Register<VerificationEventPayload>(SharedSignalsEventTypes.Verification));
        builder.Services.AddDistributedMemoryCache();
        builder.Services.AddDistributedReplayCache();
        builder.Services.AddSharedSignalsReceiver(new SharedSignalsValidationOptions
        {
            ExpectedAudience = ReceiverId,
            ExpectedIssuers = [TransmitterIssuer],
            StreamIssuer = TransmitterIssuer,
        });
        builder.Services.AddSingleton<ISecurityEventSink>(_sink);

        var app = builder.Build();
        app.MapPushDeliveryEndpoint("/events");
        await app.StartAsync(TestContext.Current.CancellationToken);
        return app;
    }

    private static EmailSubject Jdoe() => new("jdoe@example.com");

    private sealed class RecordingSink : ISecurityEventSink
    {
        public List<ValidatedSecurityEventToken> Consumed { get; } = [];

        public Task<DeliveryError?> ConsumeAsync(
            ValidatedSecurityEventToken token,
            CancellationToken cancellationToken = default)
        {
            Consumed.Add(token);
            return Task.FromResult<DeliveryError?>(null);
        }
    }

    private sealed class FixedKeyResolver(params JsonWebKey[] keys) : IIssuerKeyResolver
    {
        public async IAsyncEnumerable<JsonWebKey> ResolveSigningKeysAsync(
            string issuer,
            string? keyId = null,
            [EnumeratorCancellation] CancellationToken cancellationToken = default)
        {
            await Task.Yield();
            foreach (var key in keys)
            {
                yield return key;
            }
        }
    }
}
