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
using Abblix.Oidc.Server.Model;
using Xunit;
using RegistrationMembers = Abblix.Oidc.Server.Model.ClientRegistrationRequest.Parameters;
using ResponseParameters = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

/// <summary>
/// A client registered to push its requests (RFC 9126 section 6) starts no flow otherwise.
/// </summary>
public class PushedRequestRequirementTests(TestFactory factory) : RequestObjectTestBase(factory)
{
    [Fact]
    public async Task A_client_that_must_push_gets_no_code_for_a_request_object_sent_directly()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var signed = await SignRequestAsync(client, discovery, CodeRequestParameters(), registeredWith: new JsonObject
        {
            [RegistrationMembers.RequirePushedAuthorizationRequests] = true,
        });
        var query = new Dictionary<string, string>
        {
            [AuthorizationRequest.Parameters.ClientId] = signed.ClientId,
            [AuthorizationRequest.Parameters.Request] = signed.RequestObject,
        };

        using var response = await client.GetAsync(
            QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, query), TestContext.Current.CancellationToken);

        var raw = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.True(
            response.StatusCode == HttpStatusCode.BadRequest,
            $"answered {(int)response.StatusCode}, Location {response.Headers.Location}: {raw}");
        Assert.Equal(
            ErrorCodes.InvalidRequest, JsonNode.Parse(raw)![ResponseParameters.Error]!.GetValue<string>());
    }

    [Fact]
    public async Task A_client_that_must_push_gets_a_code_for_a_request_object_it_pushed()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var signed = await SignRequestAsync(client, discovery, CodeRequestParameters(), registeredWith: new JsonObject
        {
            [RegistrationMembers.RequirePushedAuthorizationRequests] = true,
        });
        var pushed = await PushAuthorizationRequestAsync(client, discovery, new Dictionary<string, string>
        {
            [AuthorizationRequest.Parameters.ClientId] = signed.ClientId,
            [ClientRequest.Parameters.ClientSecret] = signed.ClientSecret,
            [AuthorizationRequest.Parameters.Request] = signed.RequestObject,
        });

        Assert.NotEmpty(await AuthorizeAndExtractCodeAsync(client, discovery, new Dictionary<string, string>
        {
            [AuthorizationRequest.Parameters.RequestUri] =
                pushed[AuthorizationRequest.Parameters.RequestUri]!.GetValue<string>(),
        }));
    }
}
