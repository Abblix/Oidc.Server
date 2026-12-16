// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.AspNetCore;
using Microsoft.AspNetCore.Http.Metadata;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Xunit;
using Abblix.Oidc.Server.E2E.Tests;

namespace Abblix.Oidc.Server.MinimalApi.E2E.Tests;

// A twin endpoint takes other media types, so routing does not refuse them before the token is read. It reads
// no metadata, so the API description leaves it out.
public sealed class ClientMetadataMediaTypeRoutingTests(TestFactory factory) : IClassFixture<TestFactory>
{
    [Theory]
    [InlineData("POST")]
    [InlineData("PUT")]
    public void The_endpoint_of_another_media_type_is_left_out_of_the_description(string method)
    {
        var services = factory.Services;
        var routes = services.GetRequiredService<IOptions<OidcRouteOptions>>().Value;
        var route = method is "POST" ? routes.Register : routes.RegisterClient;

        var endpoints = services.GetRequiredService<EndpointDataSource>().Endpoints
            .OfType<RouteEndpoint>()
            .Where(candidate =>
                candidate.RoutePattern.RawText == route
                && candidate.Metadata.GetMetadata<HttpMethodMetadata>()!.HttpMethods.Contains(method))
            .ToList();

        var json = Assert.Single(endpoints, endpoint => endpoint.Metadata.GetMetadata<IAcceptsMetadata>() is not null);
        Assert.NotEqual(true, json.Metadata.GetMetadata<IExcludeFromDescriptionMetadata>()?.ExcludeFromDescription);

        var other = Assert.Single(endpoints, endpoint => endpoint != json);
        Assert.True(other.Metadata.GetMetadata<IExcludeFromDescriptionMetadata>()?.ExcludeFromDescription);
        Assert.True(other.Order > json.Order);
    }
}
