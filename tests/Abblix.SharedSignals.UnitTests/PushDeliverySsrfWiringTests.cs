// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using Abblix.SecurityEvents.Infrastructure;
using Abblix.SharedSignals.Infrastructure;
using Abblix.SharedSignals.Transmitter;
using Abblix.Tests.Shared;
using Abblix.Utils;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Abblix.SharedSignals.UnitTests;

// The address check must sit on the connection, not only before it: a redirect or a DNS rebinding would carry
// a delivery to an address nothing vetted.
public class PushDeliverySsrfWiringTests
{
    private static IHttpMessageHandlerFactory HandlerFactory(params Uri[] allowedReceivers)
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddOptions();
        services.AddSecurityEvents();
        services.AddSharedSignalsTransmitter(new SharedSignalsTransmitterOptions
        {
            Issuer = "https://transmitter.test",
            AllowedReceiverAddresses = allowedReceivers,
        });
        return services.BuildServiceProvider().GetRequiredService<IHttpMessageHandlerFactory>();
    }

    // Registered by type, the optional resolver would be filled from any registration of that delegate, so a
    // host's unrelated one would silently decide what delivery addresses resolve to.
    [Fact]
    public void TheAddressPolicy_IsBuiltByTheLibrary_NotByTheContainersChoiceOfConstructor()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddOptions();
        services.AddSecurityEvents();
        services.AddSharedSignalsTransmitter(
            new SharedSignalsTransmitterOptions { Issuer = "https://transmitter.test" });

        var registration = Assert.Single(
            services,
            descriptor => descriptor.ServiceType == typeof(ReceiverAddressPolicy));

        Assert.NotNull(registration.ImplementationFactory);
    }

    private static IEnumerable<HttpMessageHandler> Chain(HttpMessageHandler handler)
    {
        for (var current = handler; current is not null;)
        {
            yield return current;
            current = current is DelegatingHandler delegating ? delegating.InnerHandler : null;
        }
    }

    [Fact]
    public async Task ThePushClientRoutesThroughTheValidatingHandler_WithRedirectsDisabled()
    {
        using var origin = new LoopbackOrigin("302 Found", "Location: http://169.254.169.254/\r\n");
        var receiver = new Uri($"http://127.0.0.1:{origin.Port}/events");
        using var handler = HandlerFactory(receiver).CreateHandler(PushDeliveryTransport.HttpClientName);

        Assert.Single(Chain(handler).OfType<ReceiverAddressValidatingHandler>());

        // The redirect-following that would carry a delivery to an unvetted second address is off, so a receiver's
        // 3xx comes back as an ordinary non-success response instead, driven to a receiver the operator named.
        using var invoker = new HttpMessageInvoker(handler, disposeHandler: false);
        using var response = await invoker.SendAsync(
            new HttpRequestMessage(HttpMethod.Post, receiver), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Found, response.StatusCode);
        Assert.Equal(1, origin.Requests);
    }

    // A redirect target or a rebound name shows up here, so the guard must refuse it before the transport.
    [Fact]
    public async Task TheValidatingHandler_RefusesAnInternalAddressBeforeConnecting()
    {
        var probe = new ConnectionProbe();
        var guard = new ReceiverAddressValidatingHandler(
            new ReceiverAddressPolicy(new SharedSignalsTransmitterOptions { Issuer = "https://transmitter.test" }))
        {
            InnerHandler = probe,
        };
        using var client = new HttpClient(guard);

        await Assert.ThrowsAsync<OutboundAddressRefusedException>(() => client.GetAsync(
            new Uri("https://169.254.169.254/events"), TestContext.Current.CancellationToken));

        // The refusal happened before anything reached the transport.
        Assert.Equal(0, probe.Requests);
    }

    // The name passes every rule a string can be judged by; only the address it resolves to is internal.
    [Fact]
    public async Task TheValidatingHandler_RefusesANameStandingForAnInternalAddress()
    {
        var probe = new ConnectionProbe();
        var guard = new ReceiverAddressValidatingHandler(
            new ReceiverAddressPolicy(
                new SharedSignalsTransmitterOptions { Issuer = "https://transmitter.test" },
                (_, _) => Task.FromResult(new[] { IPAddress.Parse("10.0.0.1") })));
        guard.InnerHandler!.Dispose();
        guard.InnerHandler = probe;
        using var client = new HttpClient(guard);

        await Assert.ThrowsAsync<OutboundAddressRefusedException>(() => client.PostAsync(
            new Uri("https://receiver.example.com/events"), null, TestContext.Current.CancellationToken));

        Assert.Equal(0, probe.Requests);
    }

    // An HTTPS receiver is reached through a CONNECT tunnel.
    [Fact]
    public async Task TheNamedOutboundProxy_CarriesTheDelivery()
    {
        using var proxy = new LoopbackOrigin();
        var guard = new ReceiverAddressValidatingHandler(
            new ReceiverAddressPolicy(
                new SharedSignalsTransmitterOptions
                {
                    Issuer = "https://transmitter.test",
                    OutboundProxy = new Uri($"http://127.0.0.1:{proxy.Port}/"),
                },
                (_, _) => Task.FromResult(new[] { IPAddress.Parse("93.184.216.34") })));
        using var invoker = new HttpMessageInvoker(guard);
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        deadline.CancelAfter(TimeSpan.FromSeconds(10));

        // The stand-in proxy speaks no TLS inside the tunnel, so the delivery fails once the proxy was asked
        await Assert.ThrowsAnyAsync<Exception>(() => invoker.SendAsync(
            new HttpRequestMessage(HttpMethod.Post, "https://receiver.example.com/events"), deadline.Token));

        Assert.Equal(["CONNECT receiver.example.com:443 HTTP/1.1"], proxy.RequestLines);
    }

    private sealed class ConnectionProbe : HttpMessageHandler
    {
        public int Requests { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            Requests++;
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK));
        }
    }
}
