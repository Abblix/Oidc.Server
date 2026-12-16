// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Net;
using System.Net.Http;
using System.Threading.Tasks;
using Abblix.Tests.Shared;
using Abblix.Oidc.Server.Features;
using Abblix.Oidc.Server.Features.BackChannelAuthentication;
using Abblix.Oidc.Server.Features.LogoutNotification;
using Abblix.Oidc.Server.Features.SecureHttpFetch;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.SecureHttpFetch;

public class OutboundHttpClientResilienceTests
{
    [Theory]
    [InlineData(BackChannelNotificationTransport.HttpClientName)] // CIBA ping and push notifications
    [InlineData(BackChannelLogoutTransport.HttpClientName)]                      // back-channel logout
    [InlineData(SecureFetchTransport.HttpClientName)]                      // JWKS, request_uri, software statement
    public async Task EveryOutboundClient_AcceptsAHostResiliencePipeline(string clientName)
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddOptions();
        services.AddSecureHttpFetch();
        services.AddBackChannelAuthentication();
        services.AddBackChannelLogout();

        var origin = new FlakyOriginHandler(failuresBeforeSuccess: 2);
        services.AddHttpClient(clientName)
            .AddResilienceOfATypicalHost()
            .ConfigurePrimaryHttpMessageHandler(() => origin);

        await using var provider = services.BuildServiceProvider();
        using var handler = provider.GetRequiredService<IHttpMessageHandlerFactory>().CreateHandler(clientName);
        using var httpClient = new HttpClient(handler, disposeHandler: false);

        var response = await httpClient.GetAsync(
            new Uri("https://origin.test/"), TestContext.Current.CancellationToken);

        // Two failures were absorbed and the third attempt answered, so the pipeline the host added is not merely
        // registered on this client - it runs on this client's requests.
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(3, origin.Requests);
    }

    [Theory]
    [InlineData(BackChannelNotificationTransport.HttpClientName)]
    [InlineData(BackChannelLogoutTransport.HttpClientName)]
    [InlineData(SecureFetchTransport.HttpClientName)]
    public async Task OneHostCall_MakesEveryOutboundClientResilient(string clientName)
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddOptions();

        // The whole of what a host writes, naming nothing this library owns.
        services.ConfigureHttpClientDefaults(builder => builder.AddResilienceOfATypicalHost());

        services.AddSecureHttpFetch();
        services.AddBackChannelAuthentication();
        services.AddBackChannelLogout();

        // Per client: the library's SSRF validator is a per-client primary handler, which a default cannot replace.
        var origin = new FlakyOriginHandler(failuresBeforeSuccess: 2);
        services.AddHttpClient(clientName).ConfigurePrimaryHttpMessageHandler(() => origin);

        await using var provider = services.BuildServiceProvider();
        using var handler = provider.GetRequiredService<IHttpMessageHandlerFactory>().CreateHandler(clientName);
        using var httpClient = new HttpClient(handler, disposeHandler: false);

        var response = await httpClient.GetAsync(
            new Uri("https://origin.test/"), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(3, origin.Requests);
    }

    [Theory]
    [InlineData(BackChannelNotificationTransport.HttpClientName)]
    [InlineData(BackChannelLogoutTransport.HttpClientName)]
    [InlineData(SecureFetchTransport.HttpClientName)]
    public void AddingAResiliencePipeline_KeepsTheSsrfValidation(string clientName)
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddOptions();
        services.AddSecureHttpFetch();
        services.AddBackChannelAuthentication();
        services.AddBackChannelLogout();

        services.AddHttpClient(clientName).AddResilienceOfATypicalHost();

        using var provider = services.BuildServiceProvider();
        using var handler = provider.GetRequiredService<IHttpMessageHandlerFactory>().CreateHandler(clientName);

        var guarded = false;
        for (HttpMessageHandler? link = handler; link is not null;)
        {
            if (link is SsrfValidatingHttpMessageHandler) guarded = true;
            link = link is DelegatingHandler delegating ? delegating.InnerHandler : null;
        }

        Assert.True(guarded, $"The resilience pipeline must not displace SSRF validation on '{clientName}'.");
    }

    [Fact]
    public async Task ConfiguringOneClient_LeavesItsNeighbourUntouched()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddOptions();
        services.AddSecureHttpFetch();
        services.AddBackChannelAuthentication();
        services.AddBackChannelLogout();

        var notificationOrigin = new FlakyOriginHandler(failuresBeforeSuccess: 2);
        services.AddHttpClient(BackChannelNotificationTransport.HttpClientName)
            .AddResilienceOfATypicalHost()
            .ConfigurePrimaryHttpMessageHandler(() => notificationOrigin);

        // The neighbour gets an origin and nothing else - no pipeline of its own.
        var logoutOrigin = new FlakyOriginHandler(failuresBeforeSuccess: 2);
        services.AddHttpClient(BackChannelLogoutTransport.HttpClientName)
            .ConfigurePrimaryHttpMessageHandler(() => logoutOrigin);

        await using var provider = services.BuildServiceProvider();
        var handlerFactory = provider.GetRequiredService<IHttpMessageHandlerFactory>();

        using var notificationHandler =
            handlerFactory.CreateHandler(BackChannelNotificationTransport.HttpClientName);
        using var notifications = new HttpClient(notificationHandler, disposeHandler: false);
        var notification = await notifications.GetAsync(
            new Uri("https://origin.test/"), TestContext.Current.CancellationToken);

        using var logoutHandler = handlerFactory.CreateHandler(BackChannelLogoutTransport.HttpClientName);
        using var logouts = new HttpClient(logoutHandler, disposeHandler: false);
        var logout = await logouts.GetAsync(
            new Uri("https://origin.test/"), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, notification.StatusCode);
        Assert.Equal(3, notificationOrigin.Requests);

        Assert.Equal(HttpStatusCode.ServiceUnavailable, logout.StatusCode);
        Assert.Equal(1, logoutOrigin.Requests);
    }
}
