// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using System.Text.Json.Nodes;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.Model;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Model;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Xunit;
using RequestMembers = Abblix.Oidc.Server.Model.ClientRegistrationRequest.Parameters;
using ResponseMembers = Abblix.Oidc.Server.Model.ClientRegistrationResponse.Parameters;
using ResponseParameters = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

// RFC 9700 section 4.11.2: with registration open, an error of a client the host does not trust is not redirected.
public class RedirectUriTrustTests(TestFactory factory) : TestBase(factory)
{
    [Theory]
    [InlineData(ResponseTypes.Token, CodeChallengeMethods.S256)]
    [InlineData(ResponseTypes.Code, "S384")]
    public async Task AnErrorForAnOpenlyRegisteredClient_IsAnsweredByTheServer(string responseType, string method)
    {
        await using var host = StartHostWithTheDefaultPolicy();
        using var client = CreateClientOf(host);

        using var response = await AuthorizeAsync(client, responseType, method);

        var body = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.True(response.StatusCode == HttpStatusCode.BadRequest, $"{(int)response.StatusCode}: {body}");
        Assert.Null(response.Headers.Location);
        Assert.NotNull(JsonNode.Parse(body)![ResponseParameters.Error]);
    }

    [Theory]
    [InlineData(ResponseTypes.Token, CodeChallengeMethods.S256)]
    [InlineData(ResponseTypes.Code, "S384")]
    public async Task AnErrorForATrustedClient_IsRedirectedToIt(string responseType, string method)
    {
        using var client = CreateClient();

        using var response = await AuthorizeAsync(client, responseType, method);

        AssertErrorAtTheRedirectUri(response);
    }

    [Fact]
    public async Task AnErrorForAConfiguredClient_IsRedirectedToItByTheDefaultPolicy()
    {
        await using var host = StartHostWithTheDefaultPolicy();
        using var client = CreateClientOf(host);

        using var response = await AuthorizeAsync(
            client, ResponseTypes.Code, "S384", TestConstants.ConfidentialClientId);

        AssertErrorAtTheRedirectUri(response);
    }

    private static void AssertErrorAtTheRedirectUri(HttpResponseMessage response)
    {
        var location = response.Headers.Location;
        Assert.NotNull(location);
        Assert.StartsWith(TestConstants.RedirectUri, location.OriginalString);
        Assert.Contains(ResponseParameters.Error + "=", location.OriginalString);
    }

    private WebApplicationFactory<Program> StartHostWithTheDefaultPolicy()
        => Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
            services.Replace(ServiceDescriptor.Singleton<IRedirectUriTrustPolicy, RedirectUriTrustPolicy>())));

    private static HttpClient CreateClientOf(WebApplicationFactory<Program> host)
        => host.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = TestServerAddress.BaseAddress,
        });

    private static async Task<string> RegisterAsync(HttpClient client, DiscoveryDocument discovery)
    {
        var registered = await RegisterClientAsync(client, discovery, new JsonObject
        {
            [RequestMembers.RedirectUris] = new JsonArray(TestConstants.RedirectUri),
            [RequestMembers.GrantTypes] = new JsonArray(GrantTypes.AuthorizationCode),
            [RequestMembers.ResponseTypes] = new JsonArray(ResponseTypes.Code),
        });
        return registered[ResponseMembers.ClientId]!.GetValue<string>();
    }

    private static async Task<HttpResponseMessage> AuthorizeAsync(
        HttpClient client, string responseType, string method, string? configuredClientId = null)
    {
        var discovery = await FetchDiscoveryAsync(client);

        var parameters = new Dictionary<string, string>
        {
            [AuthorizationRequest.Parameters.ClientId] = configuredClientId ?? await RegisterAsync(client, discovery),
            [AuthorizationRequest.Parameters.ResponseType] = responseType,
            [AuthorizationRequest.Parameters.RedirectUri] = TestConstants.RedirectUri,
            [AuthorizationRequest.Parameters.Scope] = Scopes.OpenId,
            [AuthorizationRequest.Parameters.State] = Guid.NewGuid().ToString("N"),
            [AuthorizationRequest.Parameters.Nonce] = Guid.NewGuid().ToString("N"),
            [AuthorizationRequest.Parameters.CodeChallenge] = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
            [AuthorizationRequest.Parameters.CodeChallengeMethod] = method,
        };
        return await client.GetAsync(
            QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, parameters), TestContext.Current.CancellationToken);
    }
}
