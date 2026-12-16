// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using System.Net.Http.Json;
using Abblix.Jwt;
using Abblix.SecurityEvents.Infrastructure;
using Abblix.SharedSignals.Infrastructure;
using Abblix.SharedSignals.MinimalApi;
using Abblix.SharedSignals.Transmitter;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Xunit;

namespace Abblix.SharedSignals.E2E.Tests;

// CAEP Section 2.7.2 ties its RFC 6750 errors to an insufficient token. A request with no token at all
// follows RFC 6750 Section 3.1 directly: it "lacks any authentication information", so a bare challenge.
public sealed class ManagementRefusalTests
{
    private const string Issuer = "https://transmitter.example";
    private const string SomeEvent = "https://tenant.example.com/events/membership-changed";

    // Every route under the prefix is listed, poll included, so a route that grows its own refusal shows.
    [Theory]
    [InlineData("GET", "/ssf/stream")]
    [InlineData("POST", "/ssf/stream")]
    [InlineData("PATCH", "/ssf/stream")]
    [InlineData("PUT", "/ssf/stream")]
    [InlineData("DELETE", "/ssf/stream")]
    [InlineData("GET", "/ssf/status")]
    [InlineData("POST", "/ssf/status")]
    [InlineData("POST", "/ssf/subjects:add")]
    [InlineData("POST", "/ssf/subjects:remove")]
    [InlineData("POST", "/ssf/verify")]
    [InlineData("POST", "/ssf/poll/stream-1")]
    public async Task AnUnidentifiedCaller_GetsAChallengeRatherThanABare401(string method, string route)
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var host = await StartAsync();

        // A body every bodied route will BIND: one missing required members gets a 400 from the framework's
        // binder, with no challenge, before the handler runs.
        using var request = new HttpRequestMessage(new HttpMethod(method), route)
        {
            Content = JsonContent.Create(new
            {
                stream_id = "stream-1",
                status = "enabled",
                subject = new { format = "opaque", id = "subject-1" },
            }),
        };

        using var response = await host.GetTestClient().SendAsync(request, cancellationToken);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);

        var challenge = Assert.Single(response.Headers.WwwAuthenticate);
        Assert.Equal("Bearer", challenge.Scheme);
        Assert.Equal($"realm=\"{Issuer}\"", challenge.Parameter);
    }

    // RFC 6750 Section 3.1: to a request with no credentials the server "SHOULD NOT include an error code
    // or other error information".
    [Fact]
    public async Task TheChallenge_NamesNoError()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var host = await StartAsync();

        using var response = await host.GetTestClient().GetAsync("/ssf/stream", cancellationToken);

        var challenge = Assert.Single(response.Headers.WwwAuthenticate);
        Assert.DoesNotContain("error", challenge.Parameter);
    }

    [Fact]
    public async Task AnIdentifiedCaller_IsServed()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var host = await StartAsync(_ => "receiver-1");

        using var response = await host.GetTestClient().GetAsync("/ssf/stream", cancellationToken);

        Assert.NotEqual(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Empty(response.Headers.WwwAuthenticate);
    }

    // RFC 6750 Section 3.1 invalid_request covers a missing parameter; WWW-Authenticate on a 400 is a MAY.
    // An empty stream_id names no stream either, and "stream_id" is asserted as the literal wire name.
    [Theory]
    [InlineData("DELETE", "/ssf/stream")]
    [InlineData("GET", "/ssf/status")]
    [InlineData("DELETE", "/ssf/stream?stream_id=")]
    [InlineData("GET", "/ssf/status?stream_id=")]
    public async Task AMissingStreamId_IsNamedRatherThanLeftBare(string method, string route)
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var host = await StartAsync(_ => "receiver-1");

        using var request = new HttpRequestMessage(new HttpMethod(method), route);
        using var response = await host.GetTestClient().SendAsync(request, cancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);

        var challenge = Assert.Single(response.Headers.WwwAuthenticate);
        Assert.Equal("Bearer", challenge.Scheme);
        Assert.Contains("error=\"invalid_request\"", challenge.Parameter);
        Assert.Contains("stream_id", challenge.Parameter);

        // An issuer resolving to nothing yields a well-formed challenge that omits the realm, so assert it.
        Assert.Contains($"realm=\"{Issuer}\"", challenge.Parameter);
    }

    // The LIST route takes the same stream_id parameter and answers every stream when it names none.
    [Fact]
    public async Task AMissingStreamId_OnTheListRoute_IsNotAnError()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var host = await StartAsync(_ => "receiver-1");

        using var response = await host.GetTestClient().GetAsync("/ssf/stream", cancellationToken);

        Assert.NotEqual(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Empty(response.Headers.WwwAuthenticate);

        // An empty value counts as not named here too, so the list route must not look up the empty name.
        using var empty = await host.GetTestClient().GetAsync("/ssf/stream?stream_id=", cancellationToken);

        Assert.Equal(response.StatusCode, empty.StatusCode);
        Assert.Empty(empty.Headers.WwwAuthenticate);
    }

    private static async Task<WebApplication> StartAsync(Func<HttpContext, string?>? receiverId = null)
    {
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Logging.ClearProviders();

        builder.Services.AddSecurityEvents(o =>
            o.SigningKeySource = _ => Task.FromResult<JsonWebKey>(
                JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256)));

        builder.Services.AddSharedSignalsTransmitter(new SharedSignalsTransmitterOptions
        {
            Issuer = Issuer,
            EventsSupported = [SomeEvent],
            JwksUri = new Uri($"{Issuer}/jwks"),
        });

        builder.Services.AddSingleton(new SharedSignalsEndpointOptions
        {
            ReceiverIdSelector = receiverId ?? (_ => null),
        });

        var app = builder.Build();
        app.MapSharedSignalsTransmitterEndpoints();
        await app.StartAsync();
        return app;
    }
}
