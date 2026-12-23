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
using Abblix.Oidc.Server.Model;
using Xunit;
using ResponseParameters = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

/// <summary>
/// The client an authorization request names and the one its pushed request carries are the same client: RFC 9101
/// section 6.3, which RFC 9126 section 4 applies to a pushed request.
/// </summary>
public class PushedRequestClientTests(TestFactory factory) : TestBase(factory)
{
    [Fact]
    public async Task A_request_uri_is_refused_under_a_client_id_it_was_not_pushed_for()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var requestUri = await PushAsync(client, discovery);

        using var response = await client.GetAsync(
            QueryHelpers.BuildUri(
                discovery.AuthorizationEndpoint, AuthorizeParameters(TestConstants.UnrestrictedClientId, requestUri)),
            TestContext.Current.CancellationToken);

        var raw = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.True(
            response.StatusCode == HttpStatusCode.BadRequest,
            $"/authorize answered {(int)response.StatusCode}, Location {response.Headers.Location}: {raw}");
        Assert.Equal(ErrorCodes.InvalidRequestUri, JsonNode.Parse(raw)![ResponseParameters.Error]!.GetValue<string>());
    }

    [Fact]
    public async Task A_request_uri_is_served_under_the_client_id_it_was_pushed_for()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var requestUri = await PushAsync(client, discovery);

        var code = await AuthorizeAndExtractCodeAsync(
            client, discovery, AuthorizeParameters(TestConstants.ConfidentialClientId, requestUri));

        Assert.NotEmpty(code);
    }

    private static Dictionary<string, string> AuthorizeParameters(string clientId, string requestUri) => new()
    {
        [AuthorizationRequest.Parameters.ClientId] = clientId,
        [AuthorizationRequest.Parameters.RequestUri] = requestUri,
    };

    private static async Task<string> PushAsync(HttpClient client, DiscoveryDocument discovery)
    {
        var (_, challenge) = GeneratePkcePair();
        var pushed = await PushAuthorizationRequestAsync(client, discovery, new Dictionary<string, string>
        {
            [AuthorizationRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
            [ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret,
            [AuthorizationRequest.Parameters.ResponseType] = ResponseTypes.Code,
            [AuthorizationRequest.Parameters.RedirectUri] = TestConstants.RedirectUri,
            [AuthorizationRequest.Parameters.Scope] = Scopes.OpenId,
            [AuthorizationRequest.Parameters.State] = Guid.NewGuid().ToString("N"),
            [AuthorizationRequest.Parameters.Nonce] = Guid.NewGuid().ToString("N"),
            [AuthorizationRequest.Parameters.CodeChallenge] = challenge,
            [AuthorizationRequest.Parameters.CodeChallengeMethod] = CodeChallengeMethods.S256,
        });

        return pushed[AuthorizationRequest.Parameters.RequestUri]!.GetValue<string>();
    }
}
