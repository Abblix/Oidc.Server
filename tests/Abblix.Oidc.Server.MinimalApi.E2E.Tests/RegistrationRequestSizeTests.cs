// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.AspNetCore;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json.Nodes;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Model;
using Microsoft.AspNetCore.Http.Metadata;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Xunit;
using Abblix.Oidc.Server.E2E.Tests;

namespace Abblix.Oidc.Server.MinimalApi.E2E.Tests;

// Model binding materializes unmodeled members ahead of every validator, so only a bound on the body itself
// stops an oversized registration early enough.
public sealed class RegistrationRequestSizeTests(TestFactory factory) : IClassFixture<TestFactory>
{
    private HttpClient CreateClient() => factory.CreateClient(new WebApplicationFactoryClientOptions
    {
        AllowAutoRedirect = false,
        BaseAddress = TestFactory.BaseAddress,
    });

    // Asserted as metadata: the in-memory test server has no IHttpMaxRequestBodySizeFeature, so a request
    // over the limit passes and a 413 assertion could not fail.
    [Theory]
    [InlineData("POST")]
    [InlineData("PUT")]
    public void Every_endpoint_binding_a_registration_carries_the_configured_body_limit(string method)
    {
        var services = factory.Services;
        var configured = services.GetRequiredService<IOptions<OidcOptions>>().Value.MaxRegistrationRequestSize;
        var routes = services.GetRequiredService<IOptions<OidcRouteOptions>>().Value;
        var route = method is "POST" ? routes.Register : routes.RegisterClient;

        var endpoint = RegistrationBinding(services, route, method);

        var limit = endpoint.Metadata.GetMetadata<IRequestSizeLimitMetadata>();

        Assert.NotNull(limit);
        Assert.Equal(configured, limit.MaxRequestBodySize);
    }

    // A cleared limit must attach no metadata: routing writes a null value onto the server's feature as
    // unlimited, lifting the server's own default.
    [Theory]
    [InlineData("POST")]
    [InlineData("PUT")]
    public async Task A_cleared_limit_attaches_no_metadata(string method)
    {
        await using var host = factory.WithWebHostBuilder(builder =>
            builder.ConfigureTestServices(services =>
                services.Configure<OidcOptions>(options => options.MaxRegistrationRequestSize = null)));

        var services = host.Services;
        var routes = services.GetRequiredService<IOptions<OidcRouteOptions>>().Value;
        var route = method is "POST" ? routes.Register : routes.RegisterClient;

        var endpoint = RegistrationBinding(services, route, method);

        Assert.Null(endpoint.Metadata.GetMetadata<IRequestSizeLimitMetadata>());
    }

    // Picks the JSON registration endpoint: its twin takes any other media type and reads nothing.
    private static RouteEndpoint RegistrationBinding(IServiceProvider services, string route, string method)
        => services.GetRequiredService<EndpointDataSource>().Endpoints
            .OfType<RouteEndpoint>()
            .Single(candidate =>
                candidate.RoutePattern.RawText == route
                && candidate.Metadata.GetMetadata<HttpMethodMetadata>()!.HttpMethods.Contains(method)
                && candidate.Metadata.GetMetadata<IAcceptsMetadata>() is not null);

    [Fact]
    public async Task A_registration_within_the_limit_is_accepted()
    {
        var client = CreateClient();
        var discovery = await client.FetchDiscoveryAsync();

        var response = await client.PostAsync(
            OidcFlows.Endpoint(discovery, ConfigurationResponse.Parameters.RegistrationEndpoint),
            JsonContent.Create(new JsonObject
            {
                [ClientRegistrationRequest.Parameters.ClientName] = $"within-the-limit-{Guid.NewGuid():N}",
                [ClientRegistrationRequest.Parameters.RedirectUris] =
                    new JsonArray { "https://client.example.com/callback" },
                ["x_vendor_note"] = new string('a', 1024),
            }),
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
    }
}
