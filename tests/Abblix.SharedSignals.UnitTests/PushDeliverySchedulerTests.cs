// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using Abblix.SecurityEvents.Abstractions;
using Abblix.SecurityEvents.Infrastructure;
using Abblix.SharedSignals.Infrastructure;
using Abblix.SharedSignals.Model;
using Abblix.SharedSignals.Model.Delivery;
using Abblix.SharedSignals.Transmitter;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Time.Testing;
using Xunit;

namespace Abblix.SharedSignals.UnitTests;

public class PushDeliverySchedulerTests
{
    private const string ReceiverEndpoint = "https://receiver.test/events";
    private const string Issuer = "https://transmitter.test";

    // Answers every delivery with the 202 RFC 8935 Section 2.2 defines.
    private sealed class AcceptingOrigin : HttpMessageHandler
    {
        private int _requests;

        public int Requests => Volatile.Read(ref _requests);

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _requests);
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.Accepted));
        }
    }

    // Never answers, so a pass reaching it runs until something stops it.
    private sealed class HangingOrigin : HttpMessageHandler
    {
        private int _requests;

        public int Requests => Volatile.Read(ref _requests);

        protected override async Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _requests);
            await Task.Delay(Timeout.Infinite, cancellationToken);
            return new HttpResponseMessage(HttpStatusCode.Accepted);
        }
    }

    private static ServiceProvider NewTransmitter(
        HttpMessageHandler origin,
        TimeProvider clock,
        TimeSpan? interval,
        TimeSpan leaseDuration,
        SharedSignalsTransmitterOptions? hostOptions = null)
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton(clock);
        // The sender signs each SET as it leaves, so it needs a signer although these events are queued signed
        services.AddSingleton<ISecurityEventTokenSigner, NamingSigner>();
        services.AddSecurityEvents();

        // Registered BEFORE the package so TryAddSingleton keeps it: the one way the argument and the
        // container give two answers about one setting.
        if (hostOptions is not null)
        {
            services.AddSingleton(hostOptions);
        }

        services.AddSharedSignalsTransmitter(new SharedSignalsTransmitterOptions
        {
            Issuer = Issuer,
            PushDeliveryInterval = interval,
            PushDeliveryLeaseDuration = leaseDuration,

            // The receiver is a stub rather than a host on the network, so it is permitted the way
            // an operator permits a receiver of its own.
            AllowedReceiverAddresses = [new Uri(ReceiverEndpoint)],
        });
        services.AddHttpClient(PushDeliveryTransport.HttpClientName)
            .ConfigurePrimaryHttpMessageHandler(() => origin);

        return services.BuildServiceProvider();
    }

    private static StreamState NewPushStream() => new()
    {
        ReceiverId = "receiver-a",
        Status = StreamStatuses.Enabled,
        SubjectsMode = StreamSubjectsMode.None,
        Configuration = new StreamConfiguration
        {
            StreamId = "s-1",
            Issuer = Issuer,
            Audiences = ["https://receiver.test"],
            EventsDelivered = [],
            Delivery = new PushDeliveryMethod(new Uri(ReceiverEndpoint)),
        },
    };

    // Every instance runs the scheduler, so only the claim stops double POSTs; it is held here as another
    // instance would. Releasing it then proves that nothing delivered was the claim's doing.
    [Fact]
    public async Task AStreamClaimedByAnotherInstance_IsPassedBy_AndDeliveredOnceTheClaimIsReleased()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var clock = new FakeTimeProvider(DateTimeOffset.FromUnixTimeSeconds(1754040000));
        var origin = new AcceptingOrigin();
        var interval = TimeSpan.FromSeconds(30);

        // Far longer than the whole test advances the clock, so nothing here turns on a deadline
        // firing: this test is about the claim being held, not about it running out.
        await using var provider = NewTransmitter(origin, clock, interval, TimeSpan.FromHours(1));

        await provider.GetRequiredService<IStreamStore>().TryCreateAsync(NewPushStream(), cancellationToken);
        await provider.GetRequiredService<IEventOutbox>()
            .EnqueueAsync("receiver-a", "s-1", new OutboxItem("jti-1", "a.a.a"), cancellationToken);

        // The same singleton the scheduler resolves, which is what makes this the other instance
        // rather than a second lock nobody consults.
        var lease = provider.GetRequiredService<IDeliveryLease>();
        var claim = await lease.TryAcquireAsync("push:s-1", TimeSpan.FromHours(1), cancellationToken);
        Assert.NotNull(claim);

        var scheduler = provider.GetServices<IHostedService>().OfType<PushDeliveryScheduler>().Single();
        await scheduler.StartAsync(cancellationToken);

        try
        {
            for (var attempt = 0; attempt < 10; attempt++)
            {
                clock.Advance(interval);
                await Task.Delay(10, cancellationToken);
            }

            Assert.Equal(0, origin.Requests);
            Assert.Single(await provider.GetRequiredService<IEventOutbox>()
                .PendingAsync("receiver-a", "s-1", null, cancellationToken));

            await claim.DisposeAsync();

            for (var attempt = 0; attempt < 50 && origin.Requests == 0; attempt++)
            {
                clock.Advance(interval);
                await Task.Delay(10, cancellationToken);
            }

            Assert.Equal(1, origin.Requests);
        }
        finally
        {
            await scheduler.StopAsync(cancellationToken);
        }
    }

    // A claim expires even mid-pass, so the pass is cut at that deadline or two instances deliver at once. The
    // verdict is a SECOND request: an uncut pass never leaves the first.
    [Fact]
    public async Task APassOutlivingItsClaim_IsCutOff_SoTheSweepComesRoundAgain()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var clock = new FakeTimeProvider(DateTimeOffset.FromUnixTimeSeconds(1754040000));
        var origin = new HangingOrigin();
        var interval = TimeSpan.FromSeconds(10);

        await using var provider = NewTransmitter(origin, clock, interval, TimeSpan.FromSeconds(30));

        await provider.GetRequiredService<IStreamStore>().TryCreateAsync(NewPushStream(), cancellationToken);
        await provider.GetRequiredService<IEventOutbox>()
            .EnqueueAsync("receiver-a", "s-1", new OutboxItem("jti-1", "a.a.a"), cancellationToken);

        var scheduler = provider.GetServices<IHostedService>().OfType<PushDeliveryScheduler>().Single();
        await scheduler.StartAsync(cancellationToken);

        try
        {
            for (var attempt = 0; attempt < 100 && origin.Requests < 2; attempt++)
            {
                clock.Advance(interval);
                await Task.Delay(10, cancellationToken);
            }

            Assert.Equal(2, origin.Requests);
        }
        finally
        {
            await scheduler.StopAsync(cancellationToken);
        }
    }

    [Fact]
    public async Task AQueuedEvent_IsDelivered_WithoutAnybodyAskingForAPass()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var clock = new FakeTimeProvider(DateTimeOffset.FromUnixTimeSeconds(1754040000));
        var origin = new AcceptingOrigin();
        var interval = TimeSpan.FromSeconds(30);

        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<TimeProvider>(clock);
        // The sender signs each SET as it leaves, so it needs a signer although these events are queued signed
        services.AddSingleton<ISecurityEventTokenSigner, NamingSigner>();
        services.AddSecurityEvents();
        services.AddSharedSignalsTransmitter(new SharedSignalsTransmitterOptions
        {
            Issuer = Issuer,
            PushDeliveryInterval = interval,

            // The receiver is a stub rather than a host on the network, so it is permitted the way
            // an operator permits a receiver of its own.
            AllowedReceiverAddresses = [new Uri(ReceiverEndpoint)],
        });
        services.AddHttpClient(PushDeliveryTransport.HttpClientName)
            .ConfigurePrimaryHttpMessageHandler(() => origin);

        await using var provider = services.BuildServiceProvider();

        var stream = new StreamState
        {
            ReceiverId = "receiver-a",
            Status = StreamStatuses.Enabled,
            SubjectsMode = StreamSubjectsMode.None,
            Configuration = new StreamConfiguration
            {
                StreamId = "s-1",
                Issuer = Issuer,
                Audiences = ["https://receiver.test"],
                EventsDelivered = [],
                Delivery = new PushDeliveryMethod(new Uri(ReceiverEndpoint)),
            },
        };

        await provider.GetRequiredService<IStreamStore>().TryCreateAsync(stream, cancellationToken);
        await provider.GetRequiredService<IEventOutbox>()
            .EnqueueAsync("receiver-a", "s-1", new OutboxItem("jti-1", "a.a.a"), cancellationToken);

        // Nobody calls the sender: the hosted service the registration wired is the only thing that
        // can, and the clock is what makes it.
        var scheduler = provider.GetServices<IHostedService>().OfType<PushDeliveryScheduler>().Single();
        await scheduler.StartAsync(cancellationToken);

        try
        {
            // Advanced until the pass has run, rather than once: the timer is created inside the
            // service's own task, so a single advance can land before it exists and be lost.
            for (var attempt = 0; attempt < 50 && origin.Requests == 0; attempt++)
            {
                clock.Advance(interval);
                await Task.Delay(10, cancellationToken);
            }

            Assert.Equal(1, origin.Requests);
        }
        finally
        {
            await scheduler.StopAsync(cancellationToken);
        }
    }

    // A host's pre-registered options win over the argument (TryAddSingleton), so the opt-in must be read from
    // the CONTAINER. The sweeper has no backoff, so it must not run beside a host's own.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task TheOptInIsReadFromTheContainer(bool throughTheHostsOwnOptions)
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var clock = new FakeTimeProvider(DateTimeOffset.FromUnixTimeSeconds(1754040000));
        var interval = TimeSpan.FromSeconds(30);

        var silent = new AcceptingOrigin();
        await using (var driven = NewTransmitter(silent, clock, null, TimeSpan.FromHours(1)))
        {
            await SweepAndWaitAsync(driven, clock, interval, silent, cancellationToken);

            // The queue is read as well as the origin: "nothing was POSTed" alone would also be true
            // of a pass that ran and found nothing to send.
            Assert.Equal(0, silent.Requests);
            Assert.Single(await driven.GetRequiredService<IEventOutbox>()
                .PendingAsync("receiver-a", "s-1", null, cancellationToken));
        }

        // The control, wired identically save for where the interval is set.
        var sweeping = new AcceptingOrigin();
        var hostOptions = throughTheHostsOwnOptions
            ? new SharedSignalsTransmitterOptions
            {
                Issuer = Issuer,
                PushDeliveryInterval = interval,
                PushDeliveryLeaseDuration = TimeSpan.FromHours(1),
                AllowedReceiverAddresses = [new Uri(ReceiverEndpoint)],
            }
            : null;

        await using var configured = NewTransmitter(
            sweeping,
            clock,
            throughTheHostsOwnOptions ? null : interval,
            TimeSpan.FromHours(1),
            hostOptions);

        await SweepAndWaitAsync(configured, clock, interval, sweeping, cancellationToken);

        Assert.Equal(1, sweeping.Requests);
    }

    // An absent scheduler returns rather than throws, so the caller asserts DELIVERY, not container shape.
    // Advanced repeatedly: the timer is created inside the service's task and one advance can be lost.
    private static async Task SweepAndWaitAsync(
        ServiceProvider provider,
        FakeTimeProvider clock,
        TimeSpan interval,
        AcceptingOrigin origin,
        CancellationToken cancellationToken)
    {
        await provider.GetRequiredService<IStreamStore>().TryCreateAsync(NewPushStream(), cancellationToken);
        await provider.GetRequiredService<IEventOutbox>()
            .EnqueueAsync("receiver-a", "s-1", new OutboxItem("jti-1", "a.a.a"), cancellationToken);

        if (provider.GetServices<IHostedService>().OfType<PushDeliveryScheduler>().SingleOrDefault()
            is not { } scheduler)
        {
            return;
        }

        await scheduler.StartAsync(cancellationToken);
        try
        {
            for (var attempt = 0; attempt < 50 && origin.Requests == 0; attempt++)
            {
                clock.Advance(interval);
                await Task.Delay(10, cancellationToken);
            }
        }
        finally
        {
            await scheduler.StopAsync(cancellationToken);
        }
    }
}
