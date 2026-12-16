// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Text.Json.Nodes;
using Abblix.Jwt;
using Abblix.SecurityEvents;
using Abblix.SecurityEvents.Abstractions;
using Abblix.SecurityEvents.CAEP;
using Abblix.SecurityEvents.Events;
using Abblix.SecurityEvents.Subjects;
using Abblix.SharedSignals.Model;
using Abblix.SharedSignals.Model.Delivery;
using Abblix.SharedSignals.Transmitter;
using Abblix.SecurityEvents.Infrastructure;
using Abblix.SharedSignals.Infrastructure;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace Abblix.SharedSignals.UnitTests;

// CAEP Interoperability Profile Section 3 makes a TRANSMITTER populate reason_admin with a non-empty object
// for all three use cases. No receiver must reject its absence, so the payload type stays permissive.
public sealed class CaepInteropProfileDispatchTests
{
    private const string Issuer = "https://tr.example.com";

    [Theory]
    [InlineData(CaepEventTypes.SessionRevoked)]
    [InlineData(CaepEventTypes.CredentialChange)]
    [InlineData(CaepEventTypes.DeviceComplianceChange)]
    public async Task AnEventWithNoReasonAdmin_IsRefused(string eventType)
    {
        var (dispatcher, outbox, _) = await CreateAsync(eventType, new CaepInteropProfilePolicy());

        var refusal = await Assert.ThrowsAsync<InvalidOperationException>(
            () => dispatcher.DispatchAsync(Descriptor(eventType, PayloadFor(eventType)), Cancellation));

        Assert.Contains(eventType, refusal.Message);

        // The "cannot be read" refusal carries the event type and member too, so only this phrase shows that
        // the payload did not fall through to the wrong arm.
        Assert.Contains("not a non-empty object", refusal.Message);
        Assert.Empty(await outbox.PendingAsync("receiver-a", "s-1", null, Cancellation));
    }

    // An empty dictionary is emitted as "reason_admin": {}, which a check for absence alone lets through.
    [Fact]
    public async Task AnEventWhoseReasonAdminIsEmpty_IsRefused()
    {
        var (dispatcher, _, _) = await CreateAsync(CaepEventTypes.SessionRevoked, new CaepInteropProfilePolicy());

        var refusal = await Assert.ThrowsAsync<InvalidOperationException>(
            () => dispatcher.DispatchAsync(
                Descriptor(
                    CaepEventTypes.SessionRevoked,
                    new SessionRevokedPayload { ReasonAdmin = new Dictionary<string, string>() }),
                Cancellation));

        Assert.Contains("not a non-empty object", refusal.Message);
    }

    // SecurityEventDescriptor.Payload is nullable, so a host can emit session-revoked with nothing attached.
    [Fact]
    public async Task AnEventWithNoPayloadAtAll_IsRefused()
    {
        var (dispatcher, outbox, _) = await CreateAsync(
            CaepEventTypes.SessionRevoked, new CaepInteropProfilePolicy());

        var refusal = await Assert.ThrowsAsync<InvalidOperationException>(
            () => dispatcher.DispatchAsync(
                new SecurityEventDescriptor
                {
                    EventType = CaepEventTypes.SessionRevoked,
                    Subject = new EmailSubject("jdoe@example.com"),
                },
                Cancellation));

        // Without this phrase a deleted null arm passes, answering "a payload of type '' cannot be read".
        Assert.Contains("not a non-empty object", refusal.Message);
        Assert.Empty(await outbox.PendingAsync("receiver-a", "s-1", null, Cancellation));
    }

    // Only a relayed payload reaches this: a typed one fails at deserialization. "Absent" would send the
    // host hunting upstream for a member that is there.
    [Theory]
    [InlineData("\"a message\"")]
    [InlineData("[\"en\"]")]
    [InlineData("0")]
    public async Task ARelayedMemberOfTheWrongKind_IsRefusedForWhatItIs(string rawValue)
    {
        var json = new JsonObject
        {
            [CaepClaimNames.ReasonAdmin] = JsonNode.Parse(rawValue),
        };
        var (dispatcher, _, _) = await CreateAsync(
            CaepEventTypes.SessionRevoked, new CaepInteropProfilePolicy());

        var refusal = await Assert.ThrowsAsync<InvalidOperationException>(
            () => dispatcher.DispatchAsync(
                Descriptor(CaepEventTypes.SessionRevoked, new UnknownEventPayload(json)), Cancellation));

        Assert.Contains("not a non-empty object", refusal.Message);
        Assert.DoesNotContain("absent", refusal.Message);
    }

    // An unchecked claim gives a policy that refuses nothing. The profile's prose names use cases by short
    // name such as session-revoked, not by event type URI.
    [Theory]
    [InlineData("session-revoked")]
    [InlineData("sesion-revoked")]
    [InlineData(null)]
    [InlineData("")]
    public void AClaimedUseCaseTheProfileDoesNotDefine_IsRefusedAtConstruction(string? claimed)
    {
        // A configuration binder can produce a null element. It goes first: a search returning the offending
        // ELEMENT cannot tell a found null from nothing.
        var refusal = Assert.Throws<ArgumentException>(
            () => new CaepInteropProfilePolicy(claimed!, "sesion-change"));

        // The message also lists the valid URIs, so assert the offending value itself.
        Assert.Contains(claimed is null ? "<null>" : $"'{claimed}'", refusal.Message);
    }

    [Fact]
    public void ANullAheadOfATypo_DoesNotSwallowIt()
    {
        var refusal = Assert.Throws<ArgumentException>(
            () => new CaepInteropProfilePolicy(null!, "sesion-revoked"));

        Assert.Contains("<null>", refusal.Message);
    }

    [Fact]
    public async Task AnEventCarryingReasonAdmin_IsDispatched()
    {
        var (dispatcher, outbox, _) = await CreateAsync(CaepEventTypes.SessionRevoked, new CaepInteropProfilePolicy());

        var reached = (await dispatcher.DispatchAsync(
            Descriptor(
                CaepEventTypes.SessionRevoked,
                new SessionRevokedPayload
                {
                    ReasonAdmin = new Dictionary<string, string> { ["en"] = "Landspeed policy violation" },
                }),
            Cancellation)).Reached;

        Assert.Equal(1, reached);
        Assert.Single(await outbox.PendingAsync("receiver-a", "s-1", null, Cancellation));
    }

    // The profile is a claim a deployment makes, so a host that registered no policy is unaffected.
    [Fact]
    public async Task WithNoPolicyRegistered_TheSameEventIsDispatched()
    {
        var (dispatcher, outbox, _) = await CreateAsync(CaepEventTypes.SessionRevoked, payloadPolicy: null);

        var reached = (await dispatcher.DispatchAsync(
            Descriptor(CaepEventTypes.SessionRevoked, new SessionRevokedPayload()), Cancellation)).Reached;

        Assert.Equal(1, reached);
        Assert.Single(await outbox.PendingAsync("receiver-a", "s-1", null, Cancellation));
    }

    // Profile Section 3 names three use cases; CAEP 1.0 defines more event types.
    [Fact]
    public async Task AnEventTypeOutsideTheProfilesUseCases_IsUntouched()
    {
        var (dispatcher, outbox, _) = await CreateAsync(
            CaepEventTypes.SessionEstablished, new CaepInteropProfilePolicy());

        var reached = (await dispatcher.DispatchAsync(
            Descriptor(CaepEventTypes.SessionEstablished, new SessionEstablishedPayload()), Cancellation)).Reached;

        Assert.Equal(1, reached);
        Assert.Single(await outbox.PendingAsync("receiver-a", "s-1", null, Cancellation));
    }

    // Deliberately not judged: callers of this door write state first, so a refusal would fault a receiver's
    // verification request mid-operation. A policy judges what the HOST emits.
    [Fact]
    public async Task TheFrameworksOwnDoor_IsNotJudged()
    {
        var (dispatcher, outbox, stream) = await CreateAsync(
            CaepEventTypes.SessionRevoked, new CaepInteropProfilePolicy());

        await dispatcher.DispatchToStreamAsync(
            stream,
            Descriptor(CaepEventTypes.SessionRevoked, new SessionRevokedPayload()),
            asStatusAnnouncement: false,
            cancellationToken: Cancellation);

        Assert.Single(await outbox.PendingAsync("receiver-a", "s-1", null, Cancellation));
    }

    // An unregistered event type arrives as raw JSON: it is judged by its member, not its C# class.
    [Theory]
    [InlineData(RelayedMember.Populated)]
    [InlineData(RelayedMember.Absent)]
    [InlineData(RelayedMember.EmptyObject)]
    public async Task ARelayedPayload_IsJudgedByItsJson(RelayedMember member)
    {
        var populated = member is RelayedMember.Populated;
        var json = new JsonObject();
        if (populated)
        {
            json[CaepClaimNames.ReasonAdmin] = new JsonObject { ["en"] = "Landspeed policy violation" };
        }
        else if (member is RelayedMember.EmptyObject)
        {
            json[CaepClaimNames.ReasonAdmin] = new JsonObject();
        }

        var (dispatcher, outbox, _) = await CreateAsync(
            CaepEventTypes.SessionRevoked, new CaepInteropProfilePolicy());
        var descriptor = Descriptor(CaepEventTypes.SessionRevoked, new UnknownEventPayload(json));

        if (populated)
        {
            Assert.Equal(1, (await dispatcher.DispatchAsync(descriptor, Cancellation)).Reached);
            Assert.Single(await outbox.PendingAsync("receiver-a", "s-1", null, Cancellation));
        }
        else
        {
            await Assert.ThrowsAsync<InvalidOperationException>(
                () => dispatcher.DispatchAsync(descriptor, Cancellation));
        }
    }

    // Needs its own message: "carries none" would be a false statement about contents nothing read.
    [Fact]
    public async Task APayloadThisPolicyCannotRead_IsRefusedInThoseWords()
    {
        var (dispatcher, _, _) = await CreateAsync(
            CaepEventTypes.SessionRevoked, new CaepInteropProfilePolicy());

        var refusal = await Assert.ThrowsAsync<InvalidOperationException>(
            () => dispatcher.DispatchAsync(
                Descriptor(CaepEventTypes.SessionRevoked, new HostsOwnPayload()), Cancellation));

        Assert.Contains("cannot be read", refusal.Message);
        Assert.Contains(nameof(HostsOwnPayload), refusal.Message);
    }

    // Profile Section 1: "Support for all use cases listed herein is not required in order to be considered
    // compliant with this profile", so only claimed use cases are enforced.
    [Fact]
    public async Task AnUnclaimedUseCase_IsLeftToCaep10()
    {
        var (dispatcher, outbox, _) = await CreateAsync(
            CaepEventTypes.SessionRevoked,
            new CaepInteropProfilePolicy(CaepEventTypes.CredentialChange));

        var reached = (await dispatcher.DispatchAsync(
            Descriptor(CaepEventTypes.SessionRevoked, new SessionRevokedPayload()), Cancellation)).Reached;

        Assert.Equal(1, reached);
        Assert.Single(await outbox.PendingAsync("receiver-a", "s-1", null, Cancellation));
    }

    // Built by the container, as a real deployment builds it: a registered policy is injected, and none is
    // required.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ThePolicyRegisteredInTheContainer_ReachesTheDispatcher(bool claimsTheProfile)
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSecurityEvents(options => options.SigningKeySource = _ => Task.FromResult<JsonWebKey>(
            JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256)));
        services.AddSharedSignalsTransmitter(new SharedSignalsTransmitterOptions
        {
            Issuer = Issuer,
            EventsSupported = [CaepEventTypes.SessionRevoked],
            PollEndpointFactory = streamId => new Uri($"{Issuer}/ssf/poll/{streamId}"),
        });

        if (claimsTheProfile)
        {
            services.AddSingleton<IEventPayloadPolicy, CaepInteropProfilePolicy>();
        }

        await using var provider = services.BuildServiceProvider();
        var dispatcher = provider.GetRequiredService<EventDispatcher>();
        var descriptor = Descriptor(CaepEventTypes.SessionRevoked, new SessionRevokedPayload());

        if (claimsTheProfile)
        {
            await Assert.ThrowsAsync<InvalidOperationException>(
                () => dispatcher.DispatchAsync(descriptor, Cancellation));
        }
        else
        {
            // No stream is subscribed here, so zero is the honest answer - and the point is that it
            // ANSWERED rather than refused.
            var result = await dispatcher.DispatchAsync(descriptor, Cancellation);
            Assert.Equal(0, result.Reached);
            Assert.Empty(result.NotReached);
        }
    }

    public enum RelayedMember
    {
        Populated,

        Absent,

        // The member present and empty, which CAEP 1.0 Section 2 refuses on its own.
        EmptyObject,
    }

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    private static IEventPayload PayloadFor(string eventType) => eventType switch
    {
        CaepEventTypes.SessionRevoked => new SessionRevokedPayload(),
        CaepEventTypes.CredentialChange => new CredentialChangePayload
        {
            // Required by CAEP 1.0 Section 3.3.1. Of the two the profile says only "Transmitters MAY generate
            // any allowable value of this field".
            CredentialType = CredentialChangePayload.CredentialTypes.Password,
            ChangeType = CredentialChangePayload.ChangeTypes.Revoke,
        },
        CaepEventTypes.DeviceComplianceChange => new DeviceComplianceChangePayload
        {
            PreviousStatus = DeviceComplianceChangePayload.ComplianceStatuses.Compliant,
            CurrentStatus = DeviceComplianceChangePayload.ComplianceStatuses.NotCompliant,
        },
        _ => throw new ArgumentOutOfRangeException(nameof(eventType), eventType, "No payload for this row."),
    };

    private static SecurityEventDescriptor Descriptor(string eventType, IEventPayload payload) => new()
    {
        EventType = eventType,
        Subject = new EmailSubject("jdoe@example.com"),
        Payload = payload,
    };

    private static async Task<(EventDispatcher Dispatcher, InMemoryEventOutbox Outbox, StreamState Stream)>
        CreateAsync(string eventType, IEventPayloadPolicy? payloadPolicy)
    {
        var subject = new EmailSubject("jdoe@example.com");
        var store = new InMemoryStreamStore();
        var stream = new StreamState
        {
            ReceiverId = "receiver-a",
            Status = StreamStatuses.Enabled,
            SubjectsMode = StreamSubjectsMode.None,
            AddedSubjects = [new StreamSubject(subject, Verified: true)],
            RemovedSubjects = [],
            Configuration = new StreamConfiguration
            {
                StreamId = "s-1",
                Issuer = Issuer,
                Audiences = ["https://receiver.example.com/s-1"],
                EventsDelivered = [eventType],
                Delivery = new PollDeliveryMethod(new Uri("https://tr.example.com/poll/s-1")),
            },
        };

        Assert.True(await store.TryCreateAsync(stream, Cancellation));

        var outbox = new InMemoryEventOutbox();
        return (
            new EventDispatcher(
                NullLogger<EventDispatcher>.Instance,
                store,
                outbox,
                new OptionsTransmitterIdentity(new SharedSignalsTransmitterOptions { Issuer = Issuer }),
                TestInstruments.Create(),
                payloadPolicy: payloadPolicy),
            outbox,
            stream);
    }

    // A payload of the host's own, which this policy has no way to read.
    private sealed class HostsOwnPayload : IEventPayload;
}
