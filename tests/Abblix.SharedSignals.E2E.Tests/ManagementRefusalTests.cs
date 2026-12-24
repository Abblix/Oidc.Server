// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Net.Mime;
using System.Text;
using System.Text.Json;
using Abblix.Jwt;
using Abblix.SecurityEvents.Infrastructure;
using Abblix.SecurityEvents.Subjects;
using Abblix.SharedSignals.Infrastructure;
using Abblix.SharedSignals.MinimalApi;
using Abblix.SharedSignals.Model;
using Abblix.SharedSignals.Model.Delivery;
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

    [Theory]
    [InlineData("POST")]
    [InlineData("PATCH")]
    [InlineData("PUT")]
    public async Task ADeliveryRepeatingItsMethod_IsRefused(string method)
    {
        await using var host = await StartAsync(_ => "receiver-1");
        var client = host.GetTestClient();
        var streamId = await CreateStreamAsync(client);

        Assert.Equal(HttpStatusCode.BadRequest, await SendAsync(
            client,
            method,
            "/ssf/stream",
            $$"""{"stream_id":"{{streamId}}","delivery":{"method":"{{PollDeliveryMethod.MethodUri}}","method":"{{PollDeliveryMethod.MethodUri}}"}, "events_requested":[]}"""));
    }

    // A text no Unicode string can hold, and a number whose exponent the JSON comparison cannot read
    [Theory]
    [InlineData("""{"id":"\ud800"}""")]
    [InlineData("""{"id":1e2147483648}""")]
    public async Task ASubjectThatCannotBeCompared_IsRefused_AndTheStreamTakesOthers(string workload)
    {
        await using var host = await StartAsync(_ => "receiver-1");
        var client = host.GetTestClient();
        var streamId = await CreateStreamAsync(client);

        Assert.Equal(HttpStatusCode.BadRequest, await SendSubjectAsync("/ssf/subjects:add", workload));
        Assert.Equal(HttpStatusCode.BadRequest, await SendSubjectAsync("/ssf/subjects:remove", workload));

        const string repeatingAMember = """{"id":"a","id":"b"}""";
        Assert.Equal(HttpStatusCode.OK, await SendSubjectAsync("/ssf/subjects:add", repeatingAMember));
        Assert.Equal(HttpStatusCode.NoContent, await SendSubjectAsync("/ssf/subjects:remove", repeatingAMember));

        Task<HttpStatusCode> SendSubjectAsync(string route, string value) => SendAsync(
            client,
            HttpMethods.Post,
            route,
            $$$"""{"stream_id":"{{{streamId}}}","subject":{"workload":{{{value}}},"format":"complex"}}""");
    }

    [Theory]
    [InlineData("/ssf/subjects:add")]
    [InlineData("/ssf/subjects:remove")]
    public async Task ANullSubject_IsRefused(string route)
    {
        await using var host = await StartAsync(_ => "receiver-1");
        var client = host.GetTestClient();
        var streamId = await CreateStreamAsync(client);

        Assert.Equal(HttpStatusCode.BadRequest, await SendAsync(
            client, HttpMethods.Post, route, $$"""{"stream_id":"{{streamId}}","subject":null}"""));
    }

    [Fact]
    public async Task ASubjectNamingAMemberInBytesThatAreNotUtf8_LeavesTheOtherSubjectsMatching()
    {
        await using var host = await StartAsync(_ => "receiver-1");
        var client = host.GetTestClient();
        var streamId = await CreateStreamAsync(client);

        foreach (var workload in new[] { "{\"\u00FF\":1}", "{\"id\":1}" })
        {
            Assert.Equal(HttpStatusCode.OK, await SendAsync(
                client,
                HttpMethods.Post,
                "/ssf/subjects:add",
                $$$"""{"stream_id":"{{{streamId}}}","subject":{"workload":{{{workload}}},"format":"complex"}}"""));
        }

        var dispatcher = host.Services.GetRequiredService<EventDispatcher>();
        var descriptor = new SecurityEventDescriptor
        {
            EventType = SomeEvent,
            Subject = new ComplexSubject
            {
                AdditionalMembers = new Dictionary<string, JsonElement> { ["workload"] = JsonElement.Parse("""{"id":1}""") },
            },
        };
        Assert.Equal(1, (await dispatcher.DispatchAsync(descriptor, TestContext.Current.CancellationToken)).Reached);
    }

    [Fact]
    public async Task ARemovalOfAComplexSubjectNamingNoMember_IsRefused_AndTheStreamKeepsItsEvents()
    {
        await using var host = await StartAsync(_ => "receiver-1", StreamSubjectsMode.All);
        var client = host.GetTestClient();
        var streamId = await CreateStreamAsync(client);

        var answer = await SendAsync(
            client,
            HttpMethods.Post,
            "/ssf/subjects:remove",
            $$$"""{"stream_id":"{{{streamId}}}","subject":{"format":"complex"}}""");

        var dispatcher = host.Services.GetRequiredService<EventDispatcher>();
        var descriptor = new SecurityEventDescriptor
        {
            EventType = SomeEvent,
            Subject = new ComplexSubject { User = new OpaqueSubject("user-1") },
        };
        Assert.Equal(1, (await dispatcher.DispatchAsync(descriptor, TestContext.Current.CancellationToken)).Reached);
        Assert.Equal(HttpStatusCode.BadRequest, answer);
    }

    private static async Task<string> CreateStreamAsync(HttpClient client)
    {
        using var response = await client.PostAsJsonAsync(
            "/ssf/stream",
            new CreateStreamRequest { EventsRequested = [SomeEvent], Delivery = new PollDeliveryMethod() },
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        var created = await response.Content.ReadFromJsonAsync<StreamConfiguration>(TestContext.Current.CancellationToken);
        return created!.StreamId;
    }

    private static async Task<HttpStatusCode> SendAsync(HttpClient client, string method, string route, string json)
    {
        // Latin-1 writes a character as the one byte it numbers, so a body may hold bytes that are not UTF-8
        using var request = new HttpRequestMessage(new HttpMethod(method), route)
        {
            Content = new ByteArrayContent(Encoding.Latin1.GetBytes(json))
            {
                Headers = { ContentType = new MediaTypeHeaderValue(MediaTypeNames.Application.Json) },
            },
        };
        using var response = await client.SendAsync(request, TestContext.Current.CancellationToken);
        return response.StatusCode;
    }

    private static async Task<WebApplication> StartAsync(
        Func<HttpContext, string?>? receiverId = null,
        StreamSubjectsMode defaultSubjectsMode = StreamSubjectsMode.None)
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
            DefaultSubjectsMode = defaultSubjectsMode,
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
