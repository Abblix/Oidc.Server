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
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Model;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Xunit;
using ResponseParameters = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse.Parameters;
using RequestMembers = Abblix.Oidc.Server.Model.ClientRegistrationRequest.Parameters;
using ResponseMembers = Abblix.Oidc.Server.Model.ClientRegistrationResponse.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

// RFC 6749 section 4.4: the client credentials grant "MUST only be used by confidential clients".
public class ConfidentialGrantTypesTests(TestFactory factory) : TestBase(factory)
{
    private const string PublicClientId = "public-service";
    private const string Secret = "a-secret-of-the-service-long-enough";

    [Theory]
    [InlineData(ClientAuthenticationMethods.None, HttpStatusCode.BadRequest)]
    [InlineData(ClientAuthenticationMethods.ClientSecretPost, HttpStatusCode.OK)]
    public async Task A_stored_client_uses_client_credentials_when_it_authenticates_itself(
        string method, HttpStatusCode expected)
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var clientId = $"service-{method}-{Guid.NewGuid():N}";
        await Factory.Services.GetRequiredService<IClientInfoManager>()
            .AddClientAsync(ServiceClient(clientId, method));

        using var response = await client.PostAsync(
            discovery.TokenEndpoint,
            new FormUrlEncodedContent(new Dictionary<string, string>
            {
                [TokenRequest.Parameters.GrantType] = GrantTypes.ClientCredentials,
                [ClientRequest.Parameters.ClientId] = clientId,
                [ClientRequest.Parameters.ClientSecret] = method == ClientAuthenticationMethods.None ? "" : Secret,
            }),
            TestContext.Current.CancellationToken);

        Assert.Equal(expected, response.StatusCode);
        if (expected == HttpStatusCode.BadRequest)
            await AssertErrorAsync(ErrorCodes.UnauthorizedClient, response);
    }

    [Fact]
    public async Task A_registration_of_a_public_client_with_client_credentials_is_refused()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        using var response = await client.PostAsJsonAsync(
            discovery.RegistrationEndpoint,
            PublicClientMetadata(GrantTypes.ClientCredentials),
            TestContext.Current.CancellationToken);

        await AssertErrorAsync(ErrorCodes.InvalidClientMetadata, response);
    }

    [Fact]
    public async Task An_update_giving_a_public_client_client_credentials_is_refused()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var metadata = PublicClientMetadata(GrantTypes.AuthorizationCode);
        metadata[RequestMembers.ResponseTypes] = new JsonArray(ResponseTypes.Code);
        metadata[RequestMembers.RedirectUris] = new JsonArray("https://client.example.com/callback");
        var registered = await RegisterClientAsync(client, discovery, metadata);

        metadata[RequestMembers.ClientId] = registered[ResponseMembers.ClientId]!.GetValue<string>();
        metadata[RequestMembers.GrantTypes] = new JsonArray(GrantTypes.AuthorizationCode, GrantTypes.ClientCredentials);
        using var update = new HttpRequestMessage(
            HttpMethod.Put, registered[ResponseMembers.RegistrationClientUri]!.GetValue<string>())
        {
            Content = JsonContent.Create(metadata),
        };
        update.Headers.Authorization = new AuthenticationHeaderValue(
            TokenTypes.Bearer, registered[ResponseMembers.RegistrationAccessToken]!.GetValue<string>());
        using var response = await client.SendAsync(update, TestContext.Current.CancellationToken);

        await AssertErrorAsync(ErrorCodes.InvalidClientMetadata, response);
    }

    [Fact]
    public async Task A_host_configuring_client_credentials_for_a_public_client_does_not_start()
    {
        await using var host = Factory.WithWebHostBuilder(builder =>
            builder.ConfigureTestServices(services =>
                services.PostConfigure<OidcOptions>(options =>
                    options.Clients =
                        [.. options.Clients, ServiceClient(PublicClientId, ClientAuthenticationMethods.None)])));

        var refusal = Assert.ThrowsAny<OptionsValidationException>(() => host.Services);
        Assert.Contains(PublicClientId, refusal.Message);
    }

    private static ClientInfo ServiceClient(string clientId, string method) => new(clientId)
    {
        TokenEndpointAuthMethod = method,
        ClientSecrets = method == ClientAuthenticationMethods.None
            ? null
            : [new ClientSecret { Sha512Hash = SHA512.HashData(Encoding.UTF8.GetBytes(Secret)) }],
        AllowedGrantTypes = [GrantTypes.ClientCredentials],
        AllowedResponseTypes = [],
    };

    private static JsonObject PublicClientMetadata(string grantType) => new()
    {
        [RequestMembers.ClientName] = "public-client",
        [RequestMembers.GrantTypes] = new JsonArray(grantType),
        [RequestMembers.ResponseTypes] = new JsonArray(),
        [RequestMembers.TokenEndpointAuthMethod] = ClientAuthenticationMethods.None,
    };

    private static async Task AssertErrorAsync(string expected, HttpResponseMessage response)
    {
        var body = JsonNode.Parse(
            await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))!.AsObject();
        Assert.True(response.StatusCode == HttpStatusCode.BadRequest, $"{(int)response.StatusCode}");
        Assert.Equal(expected, body[ResponseParameters.Error]!.GetValue<string>());
    }
}
