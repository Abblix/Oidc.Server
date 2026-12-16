// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using System.Net.Mime;
using System.Text.Json.Nodes;
using System.Web;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.Model;
using Microsoft.AspNetCore.Mvc.Testing;
using ResponseParameters = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse.Parameters;
using Xunit;
using Abblix.Oidc.Server.E2E.Tests;

namespace Abblix.Oidc.Server.MinimalApi.E2E.Tests;

public sealed class AuthorizationErrorDeliveryTests(TestFactory factory) : IClassFixture<TestFactory>
{
    private HttpClient CreateClient() => factory.CreateClient(new WebApplicationFactoryClientOptions
    {
        AllowAutoRedirect = false,
        BaseAddress = TestFactory.BaseAddress,
    });

    private static async Task<HttpResponseMessage> AuthorizeAsync(
        HttpClient client, JsonObject discovery, IEnumerable<KeyValuePair<string, string>> query)
    {
        var endpoint = OidcFlows.Endpoint(discovery, ConfigurationResponse.Parameters.AuthorizationEndpoint);
        return await client.GetAsync(OidcFlows.BuildQuery(endpoint, query), TestContext.Current.CancellationToken);
    }

    // The state is how a client tells this refusal from one it never started.
    [Fact]
    public async Task An_error_goes_back_to_the_registered_redirect_uri_with_the_state()
    {
        var client = CreateClient();
        var discovery = await client.FetchDiscoveryAsync();
        var state = Guid.NewGuid().ToString("N");

        var response = await AuthorizeAsync(client, discovery, new Dictionary<string, string>
        {
            [AuthorizationRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
            [AuthorizationRequest.Parameters.RedirectUri] = TestConstants.RedirectUri,
            [AuthorizationRequest.Parameters.ResponseType] = "no_such_response_type",
            [AuthorizationRequest.Parameters.Scope] = Scopes.OpenId,
            [AuthorizationRequest.Parameters.State] = state,
        });

        Assert.Equal(HttpStatusCode.SeeOther, response.StatusCode);

        var location = response.Headers.Location;
        Assert.NotNull(location);
        Assert.Equal(TestConstants.RedirectUri, location.GetLeftPart(UriPartial.Path));

        var query = HttpUtility.ParseQueryString(location.Query);
        Assert.False(string.IsNullOrEmpty(query[ResponseParameters.Error]));
        Assert.Equal(state, query[ResponseParameters.State]);
    }

    // RFC 6749 section 4.1.2.1: with an invalid redirect URI the server MUST NOT redirect to it, or the
    // authorization endpoint becomes an open redirect.
    [Fact]
    public async Task An_unregistered_redirect_uri_is_answered_directly_and_never_redirected_to()
    {
        var client = CreateClient();
        var discovery = await client.FetchDiscoveryAsync();

        var response = await AuthorizeAsync(client, discovery, new Dictionary<string, string>
        {
            [AuthorizationRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
            [AuthorizationRequest.Parameters.RedirectUri] = "https://attacker.example.com/harvest",
            [AuthorizationRequest.Parameters.ResponseType] = ResponseTypes.Code,
            [AuthorizationRequest.Parameters.Scope] = Scopes.OpenId,
            [AuthorizationRequest.Parameters.State] = Guid.NewGuid().ToString("N"),
        });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Null(response.Headers.Location);
        Assert.Equal(MediaTypeNames.Application.Json, response.Content.Headers.ContentType?.MediaType);

        var body = JsonNode.Parse(
            await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))!.AsObject();

        Assert.False(string.IsNullOrEmpty(body[ErrorResponse.Parameters.Error]?.GetValue<string>()));
    }

    // The fragment keeps the parameters out of the Referer header and server logs (OAuth 2.0 Multiple
    // Response Type Encoding Practices section 2.1); a query would leak them with no status code showing it.
    [Fact]
    public async Task Fragment_response_mode_puts_the_error_after_the_hash_and_not_in_the_query()
    {
        var client = CreateClient();
        var discovery = await client.FetchDiscoveryAsync();
        var state = Guid.NewGuid().ToString("N");

        var response = await AuthorizeAsync(client, discovery, new Dictionary<string, string>
        {
            [AuthorizationRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
            [AuthorizationRequest.Parameters.RedirectUri] = TestConstants.RedirectUri,
            [AuthorizationRequest.Parameters.ResponseType] = "no_such_response_type",
            [AuthorizationRequest.Parameters.ResponseMode] = ResponseModes.Fragment,
            [AuthorizationRequest.Parameters.Scope] = Scopes.OpenId,
            [AuthorizationRequest.Parameters.State] = state,
        });

        Assert.Equal(HttpStatusCode.SeeOther, response.StatusCode);

        var location = response.Headers.Location;
        Assert.NotNull(location);
        Assert.Equal(TestConstants.RedirectUri, location.GetLeftPart(UriPartial.Path));
        Assert.Empty(location.Query);

        var fragment = HttpUtility.ParseQueryString(location.Fragment.TrimStart('#'));
        Assert.False(string.IsNullOrEmpty(fragment[ResponseParameters.Error]));
        Assert.Equal(state, fragment[ResponseParameters.State]);
    }
}
