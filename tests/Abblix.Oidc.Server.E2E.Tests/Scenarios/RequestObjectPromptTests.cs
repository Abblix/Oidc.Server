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
using Abblix.Oidc.Server.E2E.Tests.Model;
using Abblix.Oidc.Server.Model;
using Xunit;
using ResponseParameters = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

/// <summary>
/// A <c>prompt</c> inside a request object is held to the values the query is held to.
/// </summary>
public class RequestObjectPromptTests(TestFactory factory) : RequestObjectTestBase(factory)
{
    private const string LoginAndConsent = $"{Prompts.Login} {Prompts.Consent}";

    [Theory]
    [InlineData(LoginAndConsent)]
    [InlineData("unknown")]
    public async Task An_unsupported_prompt_inside_a_request_object_is_refused(string prompt)
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var signed = await SignAsync(client, discovery, prompt);

        using var response = await AuthorizeAsync(client, discovery, signed);

        await AssertInvalidRequestAsync(response);
    }

    [Fact]
    public async Task An_unsupported_prompt_inside_a_pushed_request_object_is_refused()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var signed = await SignAsync(client, discovery, LoginAndConsent);

        using var response = await FormPostHelpers.PostFormAsync(
            client,
            discovery.PushedAuthorizationRequestEndpoint!,
            new Dictionary<string, string>
            {
                [AuthorizationRequest.Parameters.ClientId] = signed.ClientId,
                [ClientRequest.Parameters.ClientSecret] = signed.ClientSecret,
                [AuthorizationRequest.Parameters.Request] = signed.RequestObject,
            });

        await AssertInvalidRequestAsync(response);
    }

    [Fact]
    public async Task A_supported_prompt_inside_a_request_object_is_obeyed()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var signed = await SignAsync(client, discovery, Prompts.Login);

        using var response = await AuthorizeAsync(client, discovery, signed);

        Assert.StartsWith("/login?", response.Headers.Location?.PathAndQuery);
    }

    private static Task<SignedRequest> SignAsync(HttpClient client, DiscoveryDocument discovery, string prompt)
        => SignRequestAsync(client, discovery, new Dictionary<string, string>(CodeRequestParameters())
        {
            [AuthorizationRequest.Parameters.Prompt] = prompt,
        });

    private static Task<HttpResponseMessage> AuthorizeAsync(
        HttpClient client, DiscoveryDocument discovery, SignedRequest signed)
        => client.GetAsync(
            QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, new Dictionary<string, string>
            {
                [AuthorizationRequest.Parameters.ClientId] = signed.ClientId,
                [AuthorizationRequest.Parameters.Request] = signed.RequestObject,
            }),
            TestContext.Current.CancellationToken);

    private static async Task AssertInvalidRequestAsync(HttpResponseMessage response)
    {
        var raw = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.True(
            response.StatusCode == HttpStatusCode.BadRequest,
            $"answered {(int)response.StatusCode}, Location {response.Headers.Location}: {raw}");
        Assert.Equal(ErrorCodes.InvalidRequest, JsonNode.Parse(raw)![ResponseParameters.Error]!.GetValue<string>());
    }
}
