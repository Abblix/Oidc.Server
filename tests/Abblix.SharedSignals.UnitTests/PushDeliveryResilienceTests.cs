// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Tests.Shared;
using Abblix.SecurityEvents.Abstractions;
using Abblix.SecurityEvents.Infrastructure;
using Abblix.SharedSignals.Infrastructure;
using Abblix.SharedSignals.Model;
using Abblix.SharedSignals.Model.Delivery;
using Abblix.SharedSignals.Transmitter;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Abblix.SharedSignals.UnitTests;

// The sender makes one attempt by design, so it must accept a host's resilience pipeline applied to every
// client at once.
public class PushDeliveryResilienceTests
{
    // Driven through the sender, not a handler looked up by name, so a wrong HttpClientName fails the test.
    [Fact]
    public async Task OneHostCall_MakesThePushSendersDeliveryResilient()
    {
        const string receiverEndpoint = "https://receiver.test/events";

        var services = new ServiceCollection();
        services.AddLogging();
        services.AddOptions();

        // The whole of what a host writes, naming nothing this library owns.
        services.ConfigureHttpClientDefaults(builder => builder.AddResilienceOfATypicalHost());

        // The sender signs each SET as it leaves, so it needs a signer although these events are queued signed
        services.AddSingleton<ISecurityEventTokenSigner, NamingSigner>();
        services.AddSecurityEvents();
        services.AddSharedSignalsTransmitter(new SharedSignalsTransmitterOptions
        {
            Issuer = "https://transmitter.test",

            // The test receiver is a stub, not a host on the network, so it is permitted the way an operator
            // permits a receiver of its own; the resilience being measured is a separate concern.
            AllowedReceiverAddresses = [new Uri(receiverEndpoint)],
        });

        var receiver = new FlakyOriginHandler(failuresBeforeSuccess: 2);
        services.AddHttpClient(PushDeliveryTransport.HttpClientName).ConfigurePrimaryHttpMessageHandler(() => receiver);

        await using var provider = services.BuildServiceProvider();

        var outbox = provider.GetRequiredService<IEventOutbox>();
        await outbox.EnqueueAsync("receiver-a", "s-1", new OutboxItem("jti-1", "a.a.a"), TestContext.Current.CancellationToken);

        var sender = provider.GetRequiredService<PushDeliverySender>();
        var stream = new StreamState
        {
            ReceiverId = "receiver-a",
            Status = StreamStatuses.Enabled,
            SubjectsMode = StreamSubjectsMode.None,
            Configuration = new StreamConfiguration
            {
                StreamId = "s-1",
                Issuer = "https://transmitter.test",
                Audiences = ["https://receiver.test"],
                EventsDelivered = [],
                Delivery = new PushDeliveryMethod(new Uri(receiverEndpoint)),
            },
        };

        var outcome = await sender.SendPendingAsync(stream, TestContext.Current.CancellationToken);

        // The one event was delivered, which the sender could only report after two failures were retried away.
        Assert.Equal(new PushDeliveryPassOutcome(Delivered: 1, Rejected: 0), outcome);
        Assert.Equal(3, receiver.Requests);
    }
}
