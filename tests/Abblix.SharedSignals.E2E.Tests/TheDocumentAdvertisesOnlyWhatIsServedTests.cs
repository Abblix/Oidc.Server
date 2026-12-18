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
using Abblix.SharedSignals.Model;
using Abblix.SharedSignals.Transmitter;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Abblix.SharedSignals.E2E.Tests;

// A receiver caches the configuration document (SSF 1.0 Section 7.1), so an address named there and not
// served is a 404 it meets long after reading it.
public sealed class TheDocumentAdvertisesOnlyWhatIsServedTests
{
    private const string Issuer = "https://transmitter.example";
    private const string DocumentRoute = "/.well-known/ssf-configuration";

    // Where a gateway in front of this transmitter serves the management API.
    private const string Gateway = "https://gateway.example/ssf";

    // A transmitter serving configured streams may map the document alone, with no management API.
    [Fact]
    public async Task ADocumentMappedAlone_NamesNoManagementEndpoint()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var host = await StartAsync(app => app.MapSharedSignalsConfigurationDocument());

        var document = await ReadDocumentAsync(host, cancellationToken);

        // The five members are one claim, "this transmitter has a management API": none may remain.
        Assert.Null(document.ConfigurationEndpoint);
        Assert.Null(document.StatusEndpoint);
        Assert.Null(document.AddSubjectEndpoint);
        Assert.Null(document.RemoveSubjectEndpoint);
        Assert.Null(document.VerificationEndpoint);
    }

    // Exact addresses, not mere presence: the composed text is what a receiver caches.
    [Fact]
    public async Task ADocumentMappedAlone_NamesWhatTheHostSaidIsServed()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var host = await StartAsync(
            app => app.MapSharedSignalsConfigurationDocument(),
            ManagementEndpointLocator.Under(new Uri(Gateway)));

        var document = await ReadDocumentAsync(host, cancellationToken);

        Assert.Equal($"{Gateway}/stream", document.ConfigurationEndpoint!.AbsoluteUri);
        Assert.Equal($"{Gateway}/status", document.StatusEndpoint!.AbsoluteUri);
        Assert.Equal(
            $"{Gateway}/subjects:add", document.AddSubjectEndpoint!.AbsoluteUri);
        Assert.Equal(
            $"{Gateway}/subjects:remove", document.RemoveSubjectEndpoint!.AbsoluteUri);
        Assert.Equal($"{Gateway}/verify", document.VerificationEndpoint!.AbsoluteUri);
    }

    // The host's address must win over the mapped one, or internal addresses are published to the outside.
    [Fact]
    public async Task AMappedTransmitterWhoseHostNamesAGateway_AdvertisesTheGateway()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var host = await StartAsync(
            app => app.MapSharedSignalsTransmitterEndpoints(),
            ManagementEndpointLocator.Under(new Uri(Gateway)));

        var document = await ReadDocumentAsync(host, cancellationToken);

        Assert.Equal($"{Gateway}/stream", document.ConfigurationEndpoint!.AbsoluteUri);
        Assert.Equal($"{Gateway}/verify", document.VerificationEndpoint!.AbsoluteUri);
    }

    [Fact]
    public async Task ADocumentOfAMappedTransmitter_NamesTheManagementEndpoints()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var host = await StartAsync(app => app.MapSharedSignalsTransmitterEndpoints());

        var document = await ReadDocumentAsync(host, cancellationToken);

        Assert.NotNull(document.ConfigurationEndpoint);
        Assert.NotNull(document.StatusEndpoint);
        Assert.NotNull(document.AddSubjectEndpoint);
        Assert.NotNull(document.RemoveSubjectEndpoint);
        Assert.NotNull(document.VerificationEndpoint);
    }

    [Fact]
    public async Task AnAdvertisedManagementAddress_IsAnsweredRatherThanA404()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var host = await StartAsync(app => app.MapSharedSignalsTransmitterEndpoints());

        var document = await ReadDocumentAsync(host, cancellationToken);
        using var answered = await host.GetTestClient().GetAsync(
            document.ConfigurationEndpoint!.PathAndQuery, cancellationToken);

        // Unauthorized rather than OK: the route requires a caller, and this test names none. What
        // matters is that something is mapped there - a 404 would mean the document named nothing.
        Assert.Equal(HttpStatusCode.Unauthorized, answered.StatusCode);
    }

    private static Task<TransmitterConfiguration> ReadDocumentAsync(
        WebApplication host,
        CancellationToken cancellationToken)
        => host.GetTestClient().GetFromJsonAsync<TransmitterConfiguration>(DocumentRoute, cancellationToken)!;

    private static async Task<WebApplication> StartAsync(
        Action<WebApplication> map,
        Func<string, Uri>? managementEndpointFactory = null)
    {
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();

        builder.Services.AddSecurityEvents(o =>
            o.SigningKeySource = _ => Task.FromResult<JsonWebKey>(
                JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256)));
        builder.Services.AddSharedSignalsTransmitter(new SharedSignalsTransmitterOptions
        {
            Issuer = Issuer,
            ManagementEndpointFactory = managementEndpointFactory,
        });
        builder.Services.AddSingleton(new SharedSignalsEndpointOptions
        {
            ReceiverIdSelector = _ => null,
        });

        var app = builder.Build();
        map(app);
        await app.StartAsync(TestContext.Current.CancellationToken);
        return app;
    }
}
