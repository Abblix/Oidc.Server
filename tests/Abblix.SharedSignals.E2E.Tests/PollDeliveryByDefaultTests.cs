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
using Abblix.SecurityEvents.Delivery;
using Abblix.SecurityEvents.Infrastructure;
using Abblix.SharedSignals.Infrastructure;
using Abblix.SharedSignals.MinimalApi;
using Abblix.SharedSignals.Model;
using Abblix.SharedSignals.Model.Delivery;
using Abblix.SharedSignals.Transmitter;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Abblix.SharedSignals.E2E.Tests;

// CAEP Interoperability Profile 1.0 Section 2.3.8.1 requires support for either delivery method, and
// Section 2.4.5.1 lets a receiver omit the delivery object, which means poll.
public sealed class PollDeliveryByDefaultTests
{
    private const string Issuer = "https://transmitter.example";
    private const string ReceiverId = "https://receiver.example";
    private const string SomeEvent = "https://tenant.example.com/events/membership-changed";
    private const string StreamsPath = "/ssf/stream";
    private const string AlertsStream = "alerts/eu";
    private const string PushEndpoint = "https://receiver.example/events";

    // Polls the returned endpoint because a 201 alone passes over an endpoint URL pointing anywhere.
    [Fact]
    public async Task ACreateWithNoDeliveryObject_GetsAPollEndpointThatAnswers()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var host = await StartAsync();
        var client = host.GetTestClient();

        var endpoint = await PollEndpointOfNewStreamAsync(client, cancellationToken);

        using var polled = await client.PostAsJsonAsync(
            endpoint,
            new PollRequest { ReturnImmediately = true },
            cancellationToken);

        Assert.Equal(HttpStatusCode.OK, polled.StatusCode);
    }

    [Fact]
    public async Task ACreateNamingPoll_GetsAPollEndpointThatAnswers()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var host = await StartAsync();
        var client = host.GetTestClient();

        var endpoint = await PollEndpointOfNewStreamAsync(
            client, cancellationToken, new CreateStreamRequest { Delivery = new PollDeliveryMethod() });

        using var polled = await client.PostAsJsonAsync(
            endpoint,
            new PollRequest { ReturnImmediately = true },
            cancellationToken);

        Assert.Equal(HttpStatusCode.OK, polled.StatusCode);
    }

    // Only the code that maps the route knows the prefix, so a hard-coded default address would fail here.
    [Fact]
    public async Task AHostThatMovesThePrefix_GetsThePollEndpointUnderIt()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var host = await StartAsync(new SharedSignalsEndpointOptions
        {
            ReceiverIdSelector = _ => ReceiverId,
            ManagementPrefix = "/signals",
        });
        var client = host.GetTestClient();

        var endpoint = await PollEndpointOfNewStreamAsync(client, cancellationToken, prefix: "/signals");

        Assert.Equal("/signals/poll", endpoint.AbsolutePath[..endpoint.AbsolutePath.LastIndexOf('/')]);

        using var polled = await client.PostAsJsonAsync(
            endpoint,
            new PollRequest { ReturnImmediately = true },
            cancellationToken);

        Assert.Equal(HttpStatusCode.OK, polled.StatusCode);
    }

    // The two prefixes differ on purpose: a poll address following the internal one points past the proxy,
    // yet still answers any test that talks to the application directly.
    [Fact]
    public async Task AHostBehindARewritingProxy_GetsTheAdvertisedPrefix()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var host = await StartAsync(new SharedSignalsEndpointOptions
        {
            ReceiverIdSelector = _ => ReceiverId,
            ManagementPrefix = "/internal",
            AdvertisedPrefix = "/public",
        });

        var endpoint = await PollEndpointOfNewStreamAsync(
            host.GetTestClient(), cancellationToken, prefix: "/internal");

        Assert.StartsWith("/public/poll/", endpoint.AbsolutePath);
    }

    // Only a configured stream carries an operator-spelled identifier into a URL, materialized at startup.
    // A space does not prove escaping: Uri escapes it itself.
    [Fact]
    public async Task ADeclaredStreamWithASpelledOutIdentifier_GetsAnAddressThatAnswers()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var host = await StartAsync(
            configure: services => services.AddSharedSignalsConfiguredStreams(
                [new ConfiguredStream { ReceiverId = ReceiverId, StreamId = "alerts eu" }]));
        var client = host.GetTestClient();

        var streams = await client.GetFromJsonAsync<StreamConfiguration[]>(StreamsPath, cancellationToken);
        var poll = Assert.IsType<PollDeliveryMethod>(Assert.Single(streams!).Delivery);

        Assert.Equal("/ssf/poll/alerts%20eu", poll.EndpointUrl!.AbsolutePath);

        using var polled = await client.PostAsJsonAsync(
            poll.EndpointUrl,
            new PollRequest { ReturnImmediately = true },
            cancellationToken);

        Assert.Equal(HttpStatusCode.OK, polled.StatusCode);
    }

    // A PathString conversion decodes escapes and keeps only %2F, so ? or # would cut the path and give the
    // address of a DIFFERENT stream, well-formed and served.
    [Theory]
    [InlineData("alerts?eu", "%3F")]
    [InlineData("alerts#eu", "%23")]
    public async Task ADeclaredIdentifierCarryingUrlSyntax_SurvivesIntoTheAddressWhole(
        string streamId, string escaped)
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var host = await StartAsync(
            configure: services => services.AddSharedSignalsConfiguredStreams(
                [new ConfiguredStream { ReceiverId = ReceiverId, StreamId = streamId }]));

        var streams = await host.GetTestClient()
            .GetFromJsonAsync<StreamConfiguration[]>(StreamsPath, cancellationToken);
        var poll = Assert.IsType<PollDeliveryMethod>(Assert.Single(streams!).Delivery);

        Assert.Equal($"/ssf/poll/alerts{escaped}eu", poll.EndpointUrl!.AbsolutePath);
        Assert.Empty(poll.EndpointUrl.Query);

        // Polled too: a well-formed address re-encoded into one the route does not match still passes above.
        using var polled = await host.GetTestClient().PostAsJsonAsync(
            poll.EndpointUrl, new PollRequest { ReturnImmediately = true }, cancellationToken);

        Assert.Equal(HttpStatusCode.OK, polled.StatusCode);
    }

    // %2F is the one escape the decoder keeps, so the handler sees the literal alerts%2Feu; a dot segment is
    // removed before the request is sent. The check is a round trip, not a character list.
    [Theory]
    [InlineData("alerts/eu")]
    [InlineData("a b/c")]
    [InlineData("..")]
    [InlineData(".")]
    public async Task ADeclaredIdentifierThatCannotSurviveOneSegment_IsRefused(string streamId)
    {
        var refusal = await Record.ExceptionAsync(() => StartAsync(
            configure: services => services.AddSharedSignalsConfiguredStreams(
                [new ConfiguredStream { ReceiverId = ReceiverId, StreamId = streamId }])));

        Assert.IsType<InvalidOperationException>(refusal);
        Assert.Contains(streamId, refusal.Message, StringComparison.Ordinal);

        // Both refusals interpolate the stream identifier, so this tells which of the two fired.
        Assert.Contains("Rename the stream", refusal.Message, StringComparison.Ordinal);
    }

    // A transmitter serving no poll must send its operator to configure an address, not to rename a stream.
    [Fact]
    public async Task ADeclaredPollStreamOnATransmitterServingNoPoll_IsRefusedForThatInstead()
    {
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        AddTransmitter(builder, BaseOptions(), null);
        builder.Services.AddSharedSignalsConfiguredStreams(
            [new ConfiguredStream { ReceiverId = ReceiverId, StreamId = "alerts" }]);

        await using var host = builder.Build();

        var refusal = await Record.ExceptionAsync(
            () => host.StartAsync(TestContext.Current.CancellationToken));

        Assert.IsType<InvalidOperationException>(refusal);
        Assert.Contains("offers no poll delivery", refusal.Message, StringComparison.Ordinal);
    }

    // %2E%2E only looks like a dot segment. The check must build the path with the PathString constructor:
    // prefix.Add($"...") decodes it to .. and refuses a stream this host serves.
    [Fact]
    public async Task ADeclaredIdentifierThatOnlyLooksLikeADotSegment_IsServed()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var host = await StartAsync(
            configure: services => services.AddSharedSignalsConfiguredStreams(
                [new ConfiguredStream { ReceiverId = ReceiverId, StreamId = "%2E%2E" }]));
        var client = host.GetTestClient();

        var streams = await client.GetFromJsonAsync<StreamConfiguration[]>(StreamsPath, cancellationToken);
        var poll = Assert.IsType<PollDeliveryMethod>(Assert.Single(streams!).Delivery);

        using var polled = await client.PostAsJsonAsync(
            poll.EndpointUrl, new PollRequest { ReturnImmediately = true }, cancellationToken);

        Assert.Equal(HttpStatusCode.OK, polled.StatusCode);
    }

    // A push stream is delivered to, never polled, so its identifier never reaches a URL of this transmitter.
    [Fact]
    public async Task ADeclaredPushStreamWithTheSameIdentifier_IsNotRefused()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var host = await StartAsync(
            configure: services => services.AddSharedSignalsConfiguredStreams(
            [
                new ConfiguredStream
                {
                    ReceiverId = ReceiverId,
                    StreamId = AlertsStream,
                    PushEndpointUrl = new Uri(PushEndpoint),
                },
            ]));

        var streams = await host.GetTestClient()
            .GetFromJsonAsync<StreamConfiguration[]>(StreamsPath, cancellationToken);

        Assert.Equal(AlertsStream, Assert.Single(streams!).StreamId);
    }

    // CAEP Section 2.3.8.1 lets a receiver ask to move such a stream to poll, the one address it cannot have:
    // that is a refusal, not a server fault.
    [Theory]
    [InlineData("PATCH")]
    [InlineData("PUT")]
    public async Task AReceiverMovingAnUnaddressableStreamToPoll_IsRefused(string verb)
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var host = await StartAsync(
            configure: services => services.AddSharedSignalsConfiguredStreams(
            [
                new ConfiguredStream
                {
                    ReceiverId = ReceiverId,
                    StreamId = AlertsStream,
                    PushEndpointUrl = new Uri(PushEndpoint),
                },
            ]));

        using var request = new HttpRequestMessage(new HttpMethod(verb), StreamsPath)
        {
            Content = JsonContent.Create(new UpdateStreamRequest
            {
                StreamId = AlertsStream,
                Delivery = new PollDeliveryMethod(),
            }),
        };

        using var response = await host.GetTestClient().SendAsync(request, cancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);

        // A host driving StreamManagementService directly reads the description, not the status.
        var service = host.Services.GetRequiredService<StreamManagementService>();
        var refused = await service.UpdateStreamAsync(
            ReceiverId,
            new UpdateStreamRequest { StreamId = AlertsStream, Delivery = new PollDeliveryMethod() },
            cancellationToken);

        Assert.Contains("no poll address for this stream", refused.Description!, StringComparison.Ordinal);
    }

    // Rows cover a trailing separator and root spelled two ways: nothing validates a prefix, and a doubled
    // slash gives a well-formed address that matches no route.
    [Theory]
    [InlineData("/ssf/")]
    [InlineData("/api/ssf/")]
    [InlineData("/")]
    [InlineData("")]
    public async Task EveryPrefixShapeAHostCanExpress_MintsAnAddressTheRouteServes(string prefix)
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var host = await StartAsync(new SharedSignalsEndpointOptions
        {
            ReceiverIdSelector = _ => ReceiverId,
            ManagementPrefix = prefix,
        });
        var client = host.GetTestClient();

        var endpoint = await PollEndpointOfNewStreamAsync(
            client, cancellationToken, prefix: prefix.TrimEnd('/'));

        Assert.DoesNotContain("//", endpoint.AbsolutePath);

        using var polled = await client.PostAsJsonAsync(
            endpoint, new PollRequest { ReturnImmediately = true }, cancellationToken);

        Assert.Equal(HttpStatusCode.OK, polled.StatusCode);
    }

    // The host's factory is for delivery elsewhere, such as another host name; a path-rewriting proxy needs
    // only AdvertisedPrefix.
    [Fact]
    public async Task AHostWithItsOwnFactory_KeepsItsOwnAddress()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var host = await StartAsync(
            transmitter: BaseOptions() with
            {
                PollEndpointFactory = streamId => new Uri($"https://gateway.example/pull/{streamId}"),
            });

        var endpoint = await PollEndpointOfNewStreamAsync(host.GetTestClient(), cancellationToken);

        Assert.Equal("https://gateway.example", endpoint.GetLeftPart(UriPartial.Authority));
    }

    [Fact]
    public async Task ATransmitterWithNothingButAnIssuer_AdvertisesPoll()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var host = await StartAsync();

        var metadata = await host.GetTestClient().GetFromJsonAsync<TransmitterConfiguration>(
            TransmitterConfiguration.WellKnownAddress(new Uri(Issuer)).AbsolutePath,
            cancellationToken);

        Assert.Contains(PollDeliveryMethod.MethodUri, metadata!.DeliveryMethodsSupported!);
    }

    // Called on the service because no routes are mapped. A host on another web framework maps its own and
    // names them through PollEndpointFactory.
    [Fact]
    public async Task ATransmitterWhoseRoutesAreNotMapped_StillRefusesPoll()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        AddTransmitter(builder, BaseOptions(), null);

        await using var host = builder.Build();
        var service = host.Services.GetRequiredService<StreamManagementService>();

        var result = await service.CreateStreamAsync(ReceiverId, new CreateStreamRequest(), cancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, result.StatusCode);

        // Both refusal arms answer 400, so the description tells which one came.
        Assert.Contains(
            "not supported by this transmitter", result.Description!, StringComparison.Ordinal);
    }

    private static async Task<Uri> PollEndpointOfNewStreamAsync(
        HttpClient client,
        CancellationToken cancellationToken,
        CreateStreamRequest? request = null,
        string prefix = "/ssf")
    {
        using var created = await client.PostAsJsonAsync(
            $"{prefix}/stream", request ?? new CreateStreamRequest(), cancellationToken);

        Assert.Equal(HttpStatusCode.Created, created.StatusCode);

        var configuration = await created.Content.ReadFromJsonAsync<StreamConfiguration>(cancellationToken);
        var poll = Assert.IsType<PollDeliveryMethod>(configuration!.Delivery);
        return Assert.IsType<Uri>(poll.EndpointUrl);
    }

    private static SharedSignalsTransmitterOptions BaseOptions() => new()
    {
        Issuer = Issuer,
        EventsSupported = [SomeEvent],
    };

    private static async Task<WebApplication> StartAsync(
        SharedSignalsEndpointOptions? endpoints = null,
        SharedSignalsTransmitterOptions? transmitter = null,
        Action<IServiceCollection>? configure = null)
    {
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        AddTransmitter(
            builder,
            transmitter ?? BaseOptions(),
            endpoints ?? new SharedSignalsEndpointOptions { ReceiverIdSelector = _ => ReceiverId });
        configure?.Invoke(builder.Services);

        var app = builder.Build();
        app.MapSharedSignalsTransmitterEndpoints();
        await app.StartAsync(TestContext.Current.CancellationToken);
        return app;
    }

    private static void AddTransmitter(
        WebApplicationBuilder builder,
        SharedSignalsTransmitterOptions transmitter,
        SharedSignalsEndpointOptions? endpoints)
    {
        builder.Services.AddSecurityEvents(o =>
            o.SigningKeySource = _ => Task.FromResult<JsonWebKey>(
                JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256)));
        builder.Services.AddSharedSignalsTransmitter(transmitter);

        if (endpoints is not null)
        {
            builder.Services.AddSingleton(endpoints);
        }
    }
}
