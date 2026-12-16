// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json.Nodes;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.Model;
using Abblix.Oidc.Server.Model;
using Xunit;
using RegistrationRequest = Abblix.Oidc.Server.Model.ClientRegistrationRequest.Parameters;
using RegistrationResponse = Abblix.Oidc.Server.Model.ClientRegistrationResponse.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

// RFC 6749 sections 3.1 and 3.2: unrecognized parameters are ignored, even one named like an MVC
// action parameter. Minimal API has no such names, and both hosts owe the same answer.
public class ActionParameterNamedFieldTests(TestFactory factory) : TestBase(factory)
{
    [Theory]
    [InlineData("tokenRequest")]
    [InlineData("clientRequest")]
    public async Task Token_request_with_a_field_named_after_an_action_parameter_is_answered_as_without_it(
        string field)
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        await AssertAnsweredAsWithoutAsync(
            form => FormPostHelpers.PostFormAsync(client, discovery.TokenEndpoint, form),
            new Dictionary<string, string>
            {
                [TokenRequest.Parameters.GrantType] = GrantTypes.ClientCredentials,
                [TokenRequest.Parameters.Resource] = TestConstants.ApiResource,
                [ClientRequest.Parameters.ClientId] = TestConstants.ClientCredentialsClientId,
                [ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret,
            },
            field,
            HttpStatusCode.OK);
    }

    [Theory]
    [InlineData("revocationRequest")]
    [InlineData("clientRequest")]
    public async Task Revocation_request_with_a_field_named_after_an_action_parameter_is_answered_as_without_it(
        string field)
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        Assert.NotNull(discovery.RevocationEndpoint);

        await AssertAnsweredAsWithoutAsync(
            form => FormPostHelpers.PostFormAsync(client, discovery.RevocationEndpoint, form),
            ConfidentialClientForm(new() { [RevocationRequest.Parameters.Token] = "any" }),
            field,
            HttpStatusCode.OK);
    }

    [Theory]
    [InlineData("introspectionRequest")]
    [InlineData("clientRequest")]
    public async Task Introspection_request_with_a_field_named_after_an_action_parameter_is_answered_as_without_it(
        string field)
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        Assert.NotNull(discovery.IntrospectionEndpoint);

        await AssertAnsweredAsWithoutAsync(
            form => FormPostHelpers.PostFormAsync(client, discovery.IntrospectionEndpoint, form),
            ConfidentialClientForm(new() { [IntrospectionRequest.Parameters.Token] = "any" }),
            field,
            HttpStatusCode.OK);
    }

    [Theory]
    [InlineData("authorizationRequest")]
    [InlineData("clientRequest")]
    public async Task Pushed_authorization_request_with_a_field_named_after_an_action_parameter_is_answered_as_without_it(
        string field)
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        Assert.NotNull(discovery.PushedAuthorizationRequestEndpoint);
        var (_, challenge) = GeneratePkcePair();

        await AssertAnsweredAsWithoutAsync(
            form => FormPostHelpers.PostFormAsync(client, discovery.PushedAuthorizationRequestEndpoint, form),
            ConfidentialClientForm(CodeFlowParameters(TestConstants.ConfidentialClientId, challenge)),
            field,
            HttpStatusCode.Created);
    }

    // Every field may be absent here, so the resource is unregistered: the request is refused
    // when the field is read, and answered with a code if the extra field hid it.
    [Theory]
    [InlineData("deviceAuthorizationRequest")]
    [InlineData("clientRequest")]
    public async Task Device_authorization_request_with_a_field_named_after_an_action_parameter_is_answered_as_without_it(
        string field)
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        Assert.NotNull(discovery.DeviceAuthorizationEndpoint);

        // A device client has no user agent to redirect, so it declares no response type
        var registered = await RegisterClientAsync(client, discovery, new JsonObject
        {
            [RegistrationRequest.ClientName] = $"named-field-{Guid.NewGuid():N}",
            [RegistrationRequest.GrantTypes] = new JsonArray(GrantTypes.DeviceAuthorization),
            [RegistrationRequest.ResponseTypes] = new JsonArray(),
            [RegistrationRequest.TokenEndpointAuthMethod] = ClientAuthenticationMethods.ClientSecretPost,
        });

        await AssertAnsweredAsWithoutAsync(
            form => FormPostHelpers.PostFormAsync(client, discovery.DeviceAuthorizationEndpoint, form),
            new Dictionary<string, string>
            {
                [DeviceAuthorizationRequest.Parameters.Scope] = Scopes.OpenId,
                [DeviceAuthorizationRequest.Parameters.Resource] = "https://unregistered.example.com/api",
                [ClientRequest.Parameters.ClientId] = registered[RegistrationResponse.ClientId]!.GetValue<string>(),
                [ClientRequest.Parameters.ClientSecret] = registered[RegistrationResponse.ClientSecret]!.GetValue<string>(),
            },
            field,
            HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task Authorization_request_with_a_field_named_after_its_action_parameter_is_answered_as_without_it()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var (_, challenge) = GeneratePkcePair();

        await AssertAnsweredAsWithoutAsync(
            query => client.GetAsync(QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, query)),
            CodeFlowParameters(TestConstants.ConfidentialClientId, challenge),
            "authorizationRequest",
            HttpStatusCode.SeeOther);
    }

    // The userinfo request reads no client field, so only the name of its own model is a row.
    [Fact]
    public async Task UserInfo_request_with_a_field_named_after_its_action_parameter_is_answered_as_without_it()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        Assert.NotNull(discovery.UserInfoEndpoint);
        var tokens = await ObtainConfidentialOfflineTokensAsync(client, discovery);

        await AssertAnsweredAsWithoutAsync(
            form => FormPostHelpers.PostFormAsync(client, discovery.UserInfoEndpoint, form),
            new Dictionary<string, string>
            {
                [UserInfoRequest.Parameters.AccessToken] = tokens[TokenResponse.Parameters.AccessToken]!.GetValue<string>(),
            },
            "userInfoRequest",
            HttpStatusCode.OK);
    }

    // The hint is no token, so it is refused; a field hiding it would ask the user to confirm instead.
    [Fact]
    public async Task End_session_request_with_a_field_named_after_its_action_parameter_is_answered_as_without_it()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        Assert.NotNull(discovery.EndSessionEndpoint);

        await AssertAnsweredAsWithoutAsync(
            query => client.GetAsync(QueryHelpers.BuildUri(discovery.EndSessionEndpoint, query)),
            new Dictionary<string, string>
            {
                [EndSessionRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
                [EndSessionRequest.Parameters.IdTokenHint] = "not-a-token",
            },
            "request",
            HttpStatusCode.BadRequest);
    }

    [Theory]
    [InlineData("GET", HttpStatusCode.OK)]
    [InlineData("PUT", HttpStatusCode.OK)]
    [InlineData("DELETE", HttpStatusCode.NoContent)]
    public async Task Client_configuration_request_with_a_query_field_named_after_its_action_parameter_is_answered(
        string method, HttpStatusCode expected)
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var registered = await RegisterClientAsync(client, discovery, new JsonObject
        {
            [RegistrationRequest.RedirectUris] = new JsonArray(TestConstants.RedirectUri),
        });
        var clientId = registered[RegistrationResponse.ClientId]!.GetValue<string>();
        var configurationUri = new Uri(
            registered[RegistrationResponse.RegistrationClientUri]!.GetValue<string>(), UriKind.RelativeOrAbsolute);

        using var request = new HttpRequestMessage(
            new HttpMethod(method),
            QueryHelpers.BuildUri(configurationUri, new Dictionary<string, string> { ["authorizationRequest"] = "1" }));
        request.Headers.Authorization = new AuthenticationHeaderValue(
            TokenTypes.Bearer, registered[RegistrationResponse.RegistrationAccessToken]!.GetValue<string>());
        if (method == HttpMethod.Put.Method)
        {
            request.Content = JsonContent.Create(new JsonObject
            {
                [RegistrationRequest.ClientId] = clientId,
                [RegistrationRequest.RedirectUris] = new JsonArray(TestConstants.RedirectUri),
            });
        }

        var response = await client.SendAsync(request, TestContext.Current.CancellationToken);

        var raw = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.True(response.StatusCode == expected, $"{(int)response.StatusCode}: {raw}");
    }

    private static Dictionary<string, string> ConfidentialClientForm(Dictionary<string, string> parameters)
        => new(parameters)
        {
            [ClientRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
            [ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret,
        };
}
