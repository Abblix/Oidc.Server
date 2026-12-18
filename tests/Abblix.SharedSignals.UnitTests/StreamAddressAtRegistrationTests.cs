// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using System.Net.Sockets;
using Abblix.SecurityEvents;
using Abblix.SecurityEvents.Abstractions;
using Abblix.SharedSignals.Model;
using Abblix.SharedSignals.Model.Delivery;
using Abblix.SharedSignals.Transmitter;
using Abblix.Utils;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using Xunit;

namespace Abblix.SharedSignals.UnitTests;

// Registration judges only what the NAME settles (scheme, own-network host, IP literal, operator permission):
// refusing only at delivery would answer 201 and then fail forever, in a log the receiver never sees.
public class StreamAddressAtRegistrationTests
{
    private const string Receiver = "receiver-a";
    private const string EventType = "https://example.com/events/type-a";

    private static readonly Uri Cleartext = new("http://receiver.example.com/ssf/push");
    private static readonly Uri Secure = new("https://receiver.example.com/ssf/push");

    [Fact]
    public async Task ACleartextAddress_IsRefusedWhenItIsProposed()
    {
        var service = Service();

        var created = await service.CreateStreamAsync(
            Receiver, Request(Cleartext), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, created.StatusCode);
    }

    [Fact]
    public async Task ASecureAddress_IsAccepted()
    {
        var service = Service();

        var created = await service.CreateStreamAsync(
            Receiver, Request(Secure), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Created, created.StatusCode);
    }

    // Honoured at delivery only, the permission would leave the deployment needing it unable to register.
    [Fact]
    public async Task ANamedOrigin_IsAcceptedEvenInCleartext()
    {
        var service = Service(allowed: [new Uri("http://receiver.example.com")]);

        var created = await service.CreateStreamAsync(
            Receiver, Request(Cleartext), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Created, created.StatusCode);
    }

    [Fact]
    public async Task AnUpdateOntoACleartextAddress_IsRefused()
    {
        var service = Service();
        var ct = TestContext.Current.CancellationToken;

        var created = await service.CreateStreamAsync(Receiver, Request(Secure), ct);
        Assert.Equal(HttpStatusCode.Created, created.StatusCode);

        var updated = await service.UpdateStreamAsync(
            Receiver,
            new UpdateStreamRequest
            {
                StreamId = created.Body!.StreamId,
                Delivery = new PushDeliveryMethod(Cleartext),
            },
            ct);

        Assert.Equal(HttpStatusCode.BadRequest, updated.StatusCode);
    }

    // Without it, an update path refusing every delivery would satisfy the cleartext refusal.
    [Fact]
    public async Task AnUpdateOntoASecureAddress_IsAccepted()
    {
        var service = Service();
        var ct = TestContext.Current.CancellationToken;

        var created = await service.CreateStreamAsync(Receiver, Request(Secure), ct);

        var updated = await service.UpdateStreamAsync(
            Receiver,
            new UpdateStreamRequest
            {
                StreamId = created.Body!.StreamId,
                Delivery = new PushDeliveryMethod(new Uri("https://elsewhere.example.com/ssf/push")),
            },
            ct);

        Assert.Equal(HttpStatusCode.OK, updated.StatusCode);
    }

    // SSF 1.0 Section 8.1.1.1 points a receiver at "PATCH or PUT" to change a stream, so PUT is checked too.
    [Fact]
    public async Task AReplacementOntoACleartextAddress_IsRefused()
    {
        var service = Service();
        var ct = TestContext.Current.CancellationToken;

        var created = await service.CreateStreamAsync(Receiver, Request(Secure), ct);
        Assert.Equal(HttpStatusCode.Created, created.StatusCode);

        var replaced = await service.ReplaceStreamAsync(
            Receiver,
            new UpdateStreamRequest
            {
                StreamId = created.Body!.StreamId,
                EventsRequested = [EventType],
                Delivery = new PushDeliveryMethod(Cleartext),
            },
            ct);

        Assert.Equal(HttpStatusCode.BadRequest, replaced.StatusCode);
    }

    [Fact]
    public async Task AReplacementOntoASecureAddress_IsAccepted()
    {
        var service = Service();
        var ct = TestContext.Current.CancellationToken;

        var created = await service.CreateStreamAsync(Receiver, Request(Secure), ct);

        var replaced = await service.ReplaceStreamAsync(
            Receiver,
            new UpdateStreamRequest
            {
                StreamId = created.Body!.StreamId,
                EventsRequested = [EventType],
                Delivery = new PushDeliveryMethod(new Uri("https://elsewhere.example.com/ssf/push")),
            },
            ct);

        Assert.Equal(HttpStatusCode.OK, replaced.StatusCode);
    }

    private static CreateStreamRequest Request(Uri endpoint) => new()
    {
        EventsRequested = [EventType],
        Delivery = new PushDeliveryMethod(endpoint),
    };

    // Resolution fails for passing reasons, such as a receiver's DNS still propagating, and a 400 here would
    // read as a permanent refusal. The count rules out a resolver that was consulted and answered.
    [Fact]
    public async Task ARegistration_DoesNotResolveTheName()
    {
        var resolutions = 0;
        var service = Service(resolve: (_, _) =>
        {
            Interlocked.Increment(ref resolutions);
            return Task.FromException<IPAddress[]>(new SocketException((int)SocketError.HostNotFound));
        });

        var created = await service.CreateStreamAsync(
            Receiver, Request(Secure), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Created, created.StatusCode);
        Assert.Equal(0, resolutions);
    }

    // A policy that stopped resolving altogether would pass the registration test and let a public name that
    // resolves to a private address into the network.
    [Fact]
    public async Task Delivery_StillJudgesWhatTheNameResolvesTo()
    {
        var policy = new ReceiverAddressPolicy(
            new SharedSignalsTransmitterOptions { Issuer = "https://tr.example.com" },
            (_, _) => Task.FromResult<IPAddress[]>([IPAddress.Parse("169.254.169.254")]));
        var guard = new ReceiverAddressValidatingHandler(policy);
        guard.InnerHandler!.Dispose();
        guard.InnerHandler = new StubHttpHandler().Enqueue(HttpStatusCode.Accepted);
        using var client = new HttpClient(guard);

        Assert.Null(policy.RejectionOfName(Secure));
        await Assert.ThrowsAsync<Abblix.Utils.OutboundAddressRefusedException>(
            () => client.PostAsync(Secure, null, TestContext.Current.CancellationToken));
    }

    private static StreamManagementService Service(
        IReadOnlyList<Uri>? allowed = null,
        ResolveHostDelegate? resolve = null)
    {
        var options = new SharedSignalsTransmitterOptions
        {
            Issuer = "https://tr.example.com",
            EventsSupported = [EventType],
            PollEndpointFactory = streamId => new Uri($"https://tr.example.com/ssf/poll/{streamId}"),
            AllowedReceiverAddresses = allowed ?? [],
        };

        var store = new InMemoryStreamStore();
        var outbox = new InMemoryEventOutbox();
        var clock = new FakeTimeProvider(DateTimeOffset.FromUnixTimeSeconds(1754200000));
        var dispatcher = new EventDispatcher(
            NullLogger<EventDispatcher>.Instance,
            store,
            outbox,
            new OptionsTransmitterIdentity(options),
            TestInstruments.Create(),
            clock: clock);

        // A resolver of the test's own, so the one branch of the policy that is not a string comparison
        // stays out of this file: a live DNS lookup would make these tests depend on a name nobody owns.
        var policy = new ReceiverAddressPolicy(
            options,
            resolve ?? ((_, _) => Task.FromResult<IPAddress[]>([IPAddress.Parse("93.184.216.34")])));

        return new StreamManagementService(
            store, outbox, dispatcher, options, policy, PollEndpointsOf(options), clock);
    }

    private static PollEndpointLocator PollEndpointsOf(SharedSignalsTransmitterOptions options)
        => new(options, new TransmitterRoutes(), new OptionsTransmitterIdentity(options));
}
