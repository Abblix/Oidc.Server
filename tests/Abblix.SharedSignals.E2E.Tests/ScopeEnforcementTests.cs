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
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Xunit;

namespace Abblix.SharedSignals.E2E.Tests;

// CAEP Interoperability Profile Sections 2.7.2 and 2.7.3 define sufficient scope. The library never sees a
// token, so the granted scopes come from the host.
public sealed class ScopeEnforcementTests
{
    private const string Issuer = "https://transmitter.example";
    private const string SomeEvent = "https://tenant.example.com/events/membership-changed";

    [Theory]
    [InlineData("/ssf/stream")]
    [InlineData("/ssf/status")]
    public async Task AReadScopedCaller_MayReach(string route)
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var host = await StartAsync(SsfScopes.Read);

        using var response = await host.GetTestClient().GetAsync(route, cancellationToken);

        Assert.NotEqual(HttpStatusCode.Forbidden, response.StatusCode);
    }

    // The profile assigns poll no scope. It is read deliberately although an ack empties a queue: requiring
    // ssf.manage would give every receiver the scope that deletes streams.
    [Fact]
    public async Task AReadScopedCaller_MayPoll()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var host = await StartAsync(SsfScopes.Read);

        using var response = await host.GetTestClient()
            .SendAsync(Request("POST", "/ssf/poll/stream-1"), cancellationToken);

        Assert.NotEqual(HttpStatusCode.Forbidden, response.StatusCode);
    }

    // The scope filter runs before the identity check, so without a pass-through an unidentified caller gets a
    // 403 naming an error, which RFC 6750 Section 3.1 says to leave out, and never re-authenticates.
    [Fact]
    public async Task AnUnidentifiedCaller_GetsTheBare401_EvenWithScopeCheckingOn()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var host = await StartAsync(SsfScopes.Read, identified: false);

        using var response = await host.GetTestClient()
            .SendAsync(Request("POST", "/ssf/verify"), cancellationToken);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);

        var challenge = Assert.Single(response.Headers.WwwAuthenticate);
        Assert.DoesNotContain("error", challenge.Parameter);
    }

    [Theory]
    [InlineData("/ssf/stream")]
    [InlineData("/ssf/status")]
    public async Task ACallerWithAnUnrelatedScope_IsRefusedTheReadRoutes(string route)
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var host = await StartAsync("urn:example:something-else");

        using var response = await host.GetTestClient().GetAsync(route, cancellationToken);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);

        var challenge = Assert.Single(response.Headers.WwwAuthenticate);
        Assert.Contains($"scope=\"{SsfScopes.Read}\"", challenge.Parameter);
    }

    [Fact]
    public async Task ACallerWithAnUnrelatedScope_IsRefusedPoll()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var host = await StartAsync("urn:example:something-else");

        using var response = await host.GetTestClient()
            .SendAsync(Request("POST", "/ssf/poll/stream-1"), cancellationToken);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);

        var challenge = Assert.Single(response.Headers.WwwAuthenticate);
        Assert.Contains($"scope=\"{SsfScopes.Read}\"", challenge.Parameter);
    }

    [Theory]
    [InlineData("POST", "/ssf/stream")]
    [InlineData("DELETE", "/ssf/stream")]
    [InlineData("PATCH", "/ssf/stream")]
    [InlineData("PUT", "/ssf/stream")]
    [InlineData("POST", "/ssf/status")]
    [InlineData("POST", "/ssf/subjects:add")]
    [InlineData("POST", "/ssf/subjects:remove")]
    [InlineData("POST", "/ssf/verify")]
    public async Task AReadScopedCaller_IsRefusedAnythingThatChangesAStream(string method, string route)
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var host = await StartAsync(SsfScopes.Read);

        using var response = await host.GetTestClient().SendAsync(Request(method, route), cancellationToken);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);

        // RFC 6750 Section 3.1 names the code, and the scope attribute is what tells the receiver what to
        // ask its authorization server for. Without it a 403 is a dead end.
        var challenge = Assert.Single(response.Headers.WwwAuthenticate);
        Assert.Contains("insufficient_scope", challenge.Parameter);
        Assert.Contains($"scope=\"{SsfScopes.Manage}\"", challenge.Parameter);
    }

    [Theory]
    [InlineData("POST", "/ssf/stream")]
    [InlineData("PATCH", "/ssf/stream")]
    [InlineData("POST", "/ssf/verify")]
    public async Task AManageScopedCaller_IsNotRefused(string method, string route)
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var host = await StartAsync(SsfScopes.Manage);

        using var response = await host.GetTestClient().SendAsync(Request(method, route), cancellationToken);

        Assert.NotEqual(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Empty(response.Headers.WwwAuthenticate);
    }

    // Per the profile, ssf.manage covers ssf.read.
    [Fact]
    public async Task AManageScopedCaller_MayAlsoRead()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var host = await StartAsync(SsfScopes.Manage);

        using var response = await host.GetTestClient().GetAsync("/ssf/stream", cancellationToken);

        Assert.NotEqual(HttpStatusCode.Forbidden, response.StatusCode);
    }

    // A deployment that authorizes some other way sets no selector and must not be checked.
    [Fact]
    public async Task AHostThatSelectsNoScopes_EnforcesNothing()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var host = await StartAsync(grantedScope: null);

        using var response = await host.GetTestClient()
            .SendAsync(Request("POST", "/ssf/verify"), cancellationToken);

        Assert.NotEqual(HttpStatusCode.Forbidden, response.StatusCode);
    }

    private static HttpRequestMessage Request(string method, string route)
        => new(new HttpMethod(method), route)
        {
            Content = JsonContent.Create(new
            {
                stream_id = "stream-1",
                status = "enabled",
                subject = new { format = "opaque", id = "subject-1" },
            }),
        };

    // Pins a documented gap: the filter judges a route by its declared requirement and a host route declares
    // none, so it is admitted. The neighbouring 403 for the same caller shows checking is on.
    [Fact]
    public async Task ARouteTheHostAddsToTheGroup_IsNotScopeChecked()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var host = await StartAsync(
            "urn:example:something-else",
            configureGroup: group => group.MapGet("/host-added", () => Results.Ok("served")));
        var client = host.GetTestClient();

        using var refused = await client.GetAsync("/ssf/stream", cancellationToken);
        Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);

        using var admitted = await client.GetAsync("/ssf/host-added", cancellationToken);
        Assert.Equal(HttpStatusCode.OK, admitted.StatusCode);
    }

    private static async Task<WebApplication> StartAsync(
        string? grantedScope,
        bool identified = true,
        Action<RouteGroupBuilder>? configureGroup = null)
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
            ReceiverIdSelector = _ => identified ? "receiver-1" : null,
            GrantedScopesSelector = grantedScope is null
                ? null
                : _ => [grantedScope],
        });

        var app = builder.Build();
        // Mapped first and configured second: a null-conditional call does not evaluate its ARGUMENT
        // either, so folding these into one line maps no routes at all when no host route is added.
        var group = app.MapSharedSignalsTransmitterEndpoints();
        configureGroup?.Invoke(group);
        await app.StartAsync();
        return app;
    }
}
