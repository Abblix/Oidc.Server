// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using System.Text.Json.Nodes;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Features.Storages;
using Abblix.Oidc.Server.Model;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Xunit;
using RegistrationMembers = Abblix.Oidc.Server.Model.ClientRegistrationRequest.Parameters;
using ResponseParameters = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

/// <summary>
/// A client registered to sign its request objects (RFC 9101 section 10.5) meets that requirement by a signed object,
/// also where the parameters outside the object are ignored.
/// </summary>
public class SignedRequestObjectRequirementTests(TestFactory factory) : RequestObjectTestBase(factory)
{
    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public async Task A_signed_request_object_yields_a_code(bool strict, bool pushed)
    {
        await using var host = StartHost(strict);
        var client = CreateClientOf(host);
        var discovery = await FetchDiscoveryAsync(client);
        var signed = await SignAsync(client, discovery);
        var query = new Dictionary<string, string>
        {
            [AuthorizationRequest.Parameters.ClientId] = signed.ClientId,
            [AuthorizationRequest.Parameters.Request] = signed.RequestObject,
        };
        if (pushed)
        {
            var stored = await PushAuthorizationRequestAsync(client, discovery, new Dictionary<string, string>(query)
            {
                [ClientRequest.Parameters.ClientSecret] = signed.ClientSecret,
            });
            query = new Dictionary<string, string>
            {
                [AuthorizationRequest.Parameters.ClientId] = signed.ClientId,
                [AuthorizationRequest.Parameters.RequestUri] =
                    stored[AuthorizationRequest.Parameters.RequestUri]!.GetValue<string>(),
            };
        }

        Assert.NotEmpty(await AuthorizeAndExtractCodeAsync(client, discovery, query));
    }

    /// <summary>
    /// The stored request carries the parameters read from the object and not the object, which nobody reads again.
    /// </summary>
    [Fact]
    public async Task A_pushed_request_object_is_not_stored_where_outside_parameters_are_ignored()
    {
        await using var host = StartHost(strict: true);
        var client = CreateClientOf(host);
        var discovery = await FetchDiscoveryAsync(client);
        var signed = await SignAsync(client, discovery);

        var pushed = await PushAuthorizationRequestAsync(client, discovery, new Dictionary<string, string>
        {
            [AuthorizationRequest.Parameters.ClientId] = signed.ClientId,
            [AuthorizationRequest.Parameters.Request] = signed.RequestObject,
            [ClientRequest.Parameters.ClientSecret] = signed.ClientSecret,
        });

        var stored = await host.Services.GetRequiredService<IAuthorizationRequestStorage>().TryGetAsync(
            new Uri(pushed[AuthorizationRequest.Parameters.RequestUri]!.GetValue<string>()));

        Assert.NotNull(stored);
        Assert.Equal(signed.ClientId, stored.ClientId);
        Assert.Null(stored.Request);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Plain_parameters_are_refused(bool strict)
    {
        await using var host = StartHost(strict);
        var client = CreateClientOf(host);
        var discovery = await FetchDiscoveryAsync(client);
        var signed = await SignAsync(client, discovery);

        using var response = await client.GetAsync(
            QueryHelpers.BuildUri(
                discovery.AuthorizationEndpoint,
                new Dictionary<string, string>(CodeRequestParameters())
                {
                    [AuthorizationRequest.Parameters.ClientId] = signed.ClientId,
                }),
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        var raw = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.Equal(ErrorCodes.InvalidRequest, JsonNode.Parse(raw)![ResponseParameters.Error]!.GetValue<string>());
    }

    private static Task<SignedRequest> SignAsync(HttpClient client, Model.DiscoveryDocument discovery)
        => SignRequestAsync(client, discovery, CodeRequestParameters(), registeredWith: new JsonObject
        {
            [RegistrationMembers.RequireSignedRequestObject] = true,
        });

    private WebApplicationFactory<Program> StartHost(bool strict)
        => Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
            services.PostConfigure<OidcOptions>(options => options.IgnoreParametersOutsideRequestObject = strict)));

    private static HttpClient CreateClientOf(WebApplicationFactory<Program> host)
        => host.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = TestServerAddress.BaseAddress,
        });
}
