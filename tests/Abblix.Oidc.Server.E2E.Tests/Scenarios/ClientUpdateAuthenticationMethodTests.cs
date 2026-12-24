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
using System.Web;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.Model;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Model;
using Microsoft.Extensions.DependencyInjection;
using Xunit;
using ResponseParameters = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse.Parameters;
using RequestMembers = Abblix.Oidc.Server.Model.ClientRegistrationRequest.Parameters;
using ResponseMembers = Abblix.Oidc.Server.Model.ClientRegistrationResponse.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

public class ClientUpdateAuthenticationMethodTests(TestFactory factory) : TestBase(factory)
{
    // The host lets the client exchange tokens of others because it authenticates; none leaves nothing to know it by.
    [Theory]
    [InlineData(ClientAuthenticationMethods.ClientSecretPost, ClientAuthenticationMethods.None, false)]
    [InlineData(ClientAuthenticationMethods.ClientSecretPost, ClientAuthenticationMethods.ClientSecretPost, true)]
    [InlineData(ClientAuthenticationMethods.None, ClientAuthenticationMethods.None, true)]
    public async Task A_client_that_becomes_public_exchanges_as_a_newly_registered_one(
        string registeredMethod, string updatedMethod, bool exchanges)
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var (registered, status) = await RegisterAndUpdateAsync(
            client, discovery, registeredMethod, updatedMethod,
            stored => stored with { AllowCrossClientSubjectTokenExchange = true });
        Assert.Equal(HttpStatusCode.OK, status);

        var anothers = await ObtainConfidentialOfflineTokensAsync(client, discovery);
        var form = new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.TokenExchange,
            [TokenRequest.Parameters.SubjectToken] = anothers[UserInfoRequest.Parameters.AccessToken]!.GetValue<string>(),
            [TokenRequest.Parameters.SubjectTokenType] = TokenExchangeTokenTypes.AccessToken,
            [ClientRequest.Parameters.ClientId] = registered[ResponseMembers.ClientId]!.GetValue<string>(),
        };
        if (updatedMethod != ClientAuthenticationMethods.None)
            form[ClientRequest.Parameters.ClientSecret] = registered[ResponseMembers.ClientSecret]!.GetValue<string>();

        using var exchanged = await client.PostAsync(
            discovery.TokenEndpoint, new FormUrlEncodedContent(form), TestContext.Current.CancellationToken);
        var error = (await ReadJsonAsync(exchanged))["error"]?.GetValue<string>();

        Assert.Equal(exchanges ? null : ErrorCodes.InvalidRequest, error);
        Assert.Equal(exchanges ? HttpStatusCode.OK : HttpStatusCode.BadRequest, exchanged.StatusCode);
    }

    // PKCE alone binds the code to a public client, and the plain method sends the verifier through the browser.
    [Theory]
    [InlineData(ClientAuthenticationMethods.ClientSecretPost, ClientAuthenticationMethods.None, false)]
    [InlineData(ClientAuthenticationMethods.ClientSecretPost, ClientAuthenticationMethods.ClientSecretPost, true)]
    [InlineData(ClientAuthenticationMethods.None, ClientAuthenticationMethods.None, true)]
    public async Task A_client_that_becomes_public_proves_its_code_as_a_newly_registered_one(
        string registeredMethod, string updatedMethod, bool issues)
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var (registered, status) = await RegisterAndUpdateAsync(
            client, discovery, registeredMethod, updatedMethod, stored => stored with { PlainPkceAllowed = true });
        Assert.Equal(HttpStatusCode.OK, status);
        var clientId = registered[ResponseMembers.ClientId]!.GetValue<string>();

        var (verifier, _) = GeneratePkcePair();
        var parameters = CodeFlowParameters(clientId, verifier);
        parameters[AuthorizationRequest.Parameters.CodeChallengeMethod] = CodeChallengeMethods.Plain;
        using var authorized = await client.GetAsync(
            QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, parameters), TestContext.Current.CancellationToken);
        var answer = HttpUtility.ParseQueryString(authorized.Headers.Location!.Query);

        var form = new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.AuthorizationCode,
            [TokenRequest.Parameters.Code] = answer[ResponseParameters.Code] ?? "none issued",
            [TokenRequest.Parameters.RedirectUri] = TestConstants.RedirectUri,
            [TokenRequest.Parameters.CodeVerifier] = verifier,
            [ClientRequest.Parameters.ClientId] = clientId,
        };
        if (updatedMethod != ClientAuthenticationMethods.None)
            form[ClientRequest.Parameters.ClientSecret] = registered[ResponseMembers.ClientSecret]!.GetValue<string>();

        using var redeemed = await client.PostAsync(
            discovery.TokenEndpoint, new FormUrlEncodedContent(form), TestContext.Current.CancellationToken);

        Assert.Equal(issues ? HttpStatusCode.OK : HttpStatusCode.BadRequest, redeemed.StatusCode);
        Assert.Equal(issues ? null : ErrorCodes.InvalidRequest, answer[ResponseParameters.Error]);
    }

    private async Task<(JsonObject Registered, HttpStatusCode Status)> RegisterAndUpdateAsync(
        HttpClient client,
        DiscoveryDocument discovery,
        string registeredMethod,
        string updatedMethod,
        Func<ClientInfo, ClientInfo> setByTheHost)
    {
        var metadata = new JsonObject
        {
            [RequestMembers.ClientName] = $"public-{registeredMethod}-{updatedMethod}",
            [RequestMembers.RedirectUris] = new JsonArray(TestConstants.RedirectUri),
            [RequestMembers.GrantTypes] = new JsonArray(GrantTypes.AuthorizationCode, GrantTypes.TokenExchange),
            [RequestMembers.ResponseTypes] = new JsonArray(ResponseTypes.Code),
            [RequestMembers.TokenEndpointAuthMethod] = registeredMethod,
        };
        var registered = await RegisterClientAsync(client, discovery, metadata);
        var clientId = registered[ResponseMembers.ClientId]!.GetValue<string>();

        var clients = Factory.Services.GetRequiredService<IClientInfoManager>();
        var stored = await Factory.Services.GetRequiredService<IClientInfoProvider>().TryFindClientAsync(clientId);
        await clients.UpdateClientAsync(setByTheHost(stored!));

        metadata[RequestMembers.ClientId] = clientId;
        metadata[RequestMembers.TokenEndpointAuthMethod] = updatedMethod;
        using var update = new HttpRequestMessage(
            HttpMethod.Put, registered[ResponseMembers.RegistrationClientUri]!.GetValue<string>())
        {
            Content = JsonContent.Create(metadata),
        };
        update.Headers.Authorization = new AuthenticationHeaderValue(
            TokenTypes.Bearer, registered[ResponseMembers.RegistrationAccessToken]!.GetValue<string>());
        using var updated = await client.SendAsync(update, TestContext.Current.CancellationToken);
        return (registered, updated.StatusCode);
    }

    private static async Task<JsonObject> ReadJsonAsync(HttpResponseMessage response) =>
        JsonNode.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))!.AsObject();
}
