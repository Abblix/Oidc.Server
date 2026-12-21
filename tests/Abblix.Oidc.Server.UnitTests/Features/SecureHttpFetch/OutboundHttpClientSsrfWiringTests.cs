// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Features;
using Abblix.Oidc.Server.Features.BackChannelAuthentication;
using Abblix.Oidc.Server.Features.LogoutNotification;
using Abblix.Oidc.Server.Features.SecureHttpFetch;
using Abblix.Tests.Shared;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.SecureHttpFetch;

public class OutboundHttpClientSsrfWiringTests
{
    // These clients POST to client-registered URLs; unguarded, a client could point one at an internal address.
    [Theory]
    [InlineData(BackChannelNotificationTransport.HttpClientName)]
    [InlineData(BackChannelLogoutTransport.HttpClientName)]
    public void ClientCallbackHttpClients_RouteThroughSsrfValidatingHandler(string clientName)
    {
        using var serviceProvider = BuildHost().BuildServiceProvider();
        var handlerFactory = serviceProvider.GetRequiredService<IHttpMessageHandlerFactory>();

        using var handler = handlerFactory.CreateHandler(clientName);

        Assert.True(
            ChainContainsSsrfHandler(handler),
            $"HTTP client '{clientName}' must include {nameof(SsrfValidatingHttpMessageHandler)} in its handler chain.");
    }

    [Fact]
    public void HostConfiguration_ByPublishedName_ReachesTheClient_AndStaysOutsideSsrfValidation()
    {
        var services = BuildHost();

        // What a host writes to add a resilience pipeline, with a handler standing in for one.
        services.AddHttpClient(BackChannelNotificationTransport.HttpClientName)
            .AddHttpMessageHandler(() => new HostHandler());

        using var serviceProvider = services.BuildServiceProvider();
        using var handler = serviceProvider.GetRequiredService<IHttpMessageHandlerFactory>()
            .CreateHandler(BackChannelNotificationTransport.HttpClientName);

        var chain = Chain(handler).ToList();

        var hostPosition = chain.FindIndex(link => link is HostHandler);
        Assert.True(hostPosition >= 0, "The host's handler must be in the chain of the client the library resolves.");

        var ssrfPosition = chain.FindIndex(link => link is SsrfValidatingHttpMessageHandler);
        Assert.True(
            ssrfPosition > hostPosition,
            "SSRF validation must sit deeper than the host's handler, so a retried attempt is validated again.");
    }

    private static ServiceCollection BuildHost()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddOptions();
        services.AddSecureHttpFetch();
        services.AddBackChannelAuthentication();
        services.AddBackChannelLogout();
        return services;
    }

    private static bool ChainContainsSsrfHandler(HttpMessageHandler handler)
        => Chain(handler).Any(link => link is SsrfValidatingHttpMessageHandler);

    private static IEnumerable<HttpMessageHandler> Chain(HttpMessageHandler handler)
    {
        for (var current = handler; current is not null;)
        {
            yield return current;
            current = current is DelegatingHandler delegating ? delegating.InnerHandler : null;
        }
    }

    // A followed 3xx re-sends the request past the guard, to an address nothing vetted.
    [Theory]
    [InlineData(BackChannelNotificationTransport.HttpClientName)]
    [InlineData(BackChannelLogoutTransport.HttpClientName)]
    public async Task ADeployedClient_ReachesATransportThatFollowsNoRedirect(string clientName)
    {
        using var origin = new LoopbackOrigin("302 Found", "Location: http://169.254.169.254/\r\n");
        var services = BuildHost();
        services.Configure<SecureHttpFetchOptions>(options =>
            options.AllowedDestinations = [new System.Uri($"http://127.0.0.1:{origin.Port}/")]);
        using var serviceProvider = services.BuildServiceProvider();
        using var handler = serviceProvider.GetRequiredService<IHttpMessageHandlerFactory>()
            .CreateHandler(clientName);
        Assert.Single(Chain(handler).OfType<SsrfValidatingHttpMessageHandler>());

        using var invoker = new HttpMessageInvoker(handler, disposeHandler: false);
        using var response = await invoker.SendAsync(
            new HttpRequestMessage(HttpMethod.Get, $"http://127.0.0.1:{origin.Port}/"),
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Found, response.StatusCode);
        Assert.Equal(1, origin.Requests);
    }

    // Registered by type, the container would fill the optional resolver from any host registration of that
    // delegate, which would then silently decide what every outbound address resolves to.
    [Fact]
    public void TheSsrfHandler_IsBuiltByTheLibrary_NotByTheContainersChoiceOfConstructor()
    {
        var registration = Assert.Single(
            BuildHost(),
            descriptor => descriptor.ServiceType == typeof(SsrfValidatingHttpMessageHandler));

        Assert.NotNull(registration.ImplementationFactory);
    }

    private sealed class HostHandler : DelegatingHandler;
}
