// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Buffers.Text;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.Model;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Model;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using RequestMembers = Abblix.Oidc.Server.Model.ClientRegistrationRequest.Parameters;
using ResponseMembers = Abblix.Oidc.Server.Model.ClientRegistrationResponse.Parameters;
using ResponseParameters = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse.Parameters;
using Xunit;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

/// <summary>
/// Only a confidential web client goes without PKCE: a native app (RFC 8252 section 8.1) and a public client
/// (RFC 9700 section 2.1.1) use it whatever they state.
/// </summary>
public class PkceOptOutTests(TestFactory factory) : TestBase(factory)
{
    private const string ClientId = "e2e-pkce-opt-out";

    /// <summary>How an authorization request reaches the server.</summary>
    public enum Route
    {
        Query,
        Pushed,
        RequestObject,
    }

    public static TheoryData<string, string, Route, bool> StoredClients()
    {
        var rows = new TheoryData<string, string, Route, bool>();
        foreach (var route in Enum.GetValues<Route>())
        {
            rows.Add(ApplicationTypes.Native, ClientAuthenticationMethods.None, route, false);
            rows.Add(ApplicationTypes.Native, ClientAuthenticationMethods.ClientSecretPost, route, false);
            rows.Add(ApplicationTypes.Web, ClientAuthenticationMethods.None, route, false);
            rows.Add(ApplicationTypes.Web, ClientAuthenticationMethods.ClientSecretPost, route, true);
        }

        return rows;
    }

    [Theory]
    [MemberData(nameof(StoredClients))]
    public async Task A_stored_client_turning_pkce_off_goes_without_it_only_when_confidential_and_web(
        string applicationType, string authMethod, Route route, bool served)
    {
        await using var host = HostHolding(applicationType, authMethod);
        var client = CreateClientOf(host);
        var discovery = await FetchDiscoveryAsync(client);
        var parameters = CodeFlowParameters(ClientId, codeChallenge: string.Empty);
        parameters.Remove(AuthorizationRequest.Parameters.CodeChallenge);
        parameters.Remove(AuthorizationRequest.Parameters.CodeChallengeMethod);

        if (route == Route.Pushed)
        {
            if (authMethod != ClientAuthenticationMethods.None)
                parameters[ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret;
            using var pushed = await FormPostHelpers.PostFormAsync(
                client, discovery.PushedAuthorizationRequestEndpoint!, parameters);
            var answer = await ReadJsonAsync(pushed);
            if (!served)
            {
                Assert.Equal(HttpStatusCode.BadRequest, pushed.StatusCode);
                Assert.Equal(ErrorCodes.InvalidRequest, answer[ResponseParameters.Error]!.GetValue<string>());
                return;
            }

            Assert.Equal(HttpStatusCode.Created, pushed.StatusCode);
            parameters = new()
            {
                [AuthorizationRequest.Parameters.ClientId] = ClientId,
                [AuthorizationRequest.Parameters.RequestUri] =
                    answer[AuthorizationRequest.Parameters.RequestUri]!.GetValue<string>(),
            };
        }
        else if (route == Route.RequestObject)
        {
            parameters = new()
            {
                [AuthorizationRequest.Parameters.ClientId] = ClientId,
                [AuthorizationRequest.Parameters.Request] = UnsignedRequestObject(parameters),
            };
        }

        if (served)
            Assert.NotEmpty(await AuthorizeAndExtractCodeAsync(client, discovery, parameters));
        else
            Assert.Equal(ErrorCodes.InvalidRequest, await AuthorizeAndExtractErrorAsync(client, discovery, parameters));
    }

    [Theory]
    [InlineData(ApplicationTypes.Native, ClientAuthenticationMethods.None, false, HttpStatusCode.BadRequest)]
    [InlineData(ApplicationTypes.Native, ClientAuthenticationMethods.None, true, HttpStatusCode.BadRequest)]
    [InlineData(ApplicationTypes.Native, ClientAuthenticationMethods.ClientSecretBasic, false, HttpStatusCode.BadRequest)]
    [InlineData(ApplicationTypes.Web, ClientAuthenticationMethods.None, false, HttpStatusCode.BadRequest)]
    [InlineData(ApplicationTypes.Web, ClientAuthenticationMethods.None, true, HttpStatusCode.BadRequest)]
    [InlineData(ApplicationTypes.Web, ClientAuthenticationMethods.ClientSecretBasic, false, HttpStatusCode.Created)]
    [InlineData(ApplicationTypes.Web, ClientAuthenticationMethods.ClientSecretBasic, true, HttpStatusCode.OK)]
    public async Task Only_a_confidential_web_client_registers_without_pkce(
        string applicationType, string authMethod, bool onUpdate, HttpStatusCode expected)
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var metadata = MetadataOf(applicationType, authMethod);
        var registered = onUpdate ? await RegisterClientAsync(client, discovery, metadata) : null;
        metadata[RequestMembers.PkceRequired] = false;

        using var response = registered is null
            ? await client.PostAsJsonAsync(
                discovery.RegistrationEndpoint!, metadata, TestContext.Current.CancellationToken)
            : await ManageAsync(client, HttpMethod.Put, registered, metadata);

        var body = await ReadJsonAsync(response);
        Assert.True(response.StatusCode == expected, $"{(int)response.StatusCode}: {body.ToJsonString()}");
        if (expected == HttpStatusCode.BadRequest)
            Assert.Equal(ErrorCodes.InvalidClientMetadata, body[ResponseParameters.Error]!.GetValue<string>());
        else
            Assert.False(body[RequestMembers.PkceRequired]!.GetValue<bool>());
    }

    // RFC 7592 section 2.2: the update carries the metadata the read returned, so what is read has to be accepted.
    [Fact]
    public async Task A_public_client_stored_without_pkce_reads_the_choice_applied_and_sends_it_back()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var metadata = MetadataOf(ApplicationTypes.Web, ClientAuthenticationMethods.None);
        var registered = await RegisterClientAsync(client, discovery, metadata);
        using (var scope = Factory.Services.CreateScope())
        {
            var stored = await scope.ServiceProvider.GetRequiredService<IClientInfoProvider>()
                .TryFindClientAsync(registered[ResponseMembers.ClientId]!.GetValue<string>());
            stored!.PkceRequired = false;
            await scope.ServiceProvider.GetRequiredService<IClientInfoManager>().UpdateClientAsync(stored);
        }

        using var read = await ManageAsync(client, HttpMethod.Get, registered);
        var choice = (await ReadJsonAsync(read))[RequestMembers.PkceRequired]!.GetValue<bool>();
        metadata[RequestMembers.PkceRequired] = choice;
        using var updated = await ManageAsync(client, HttpMethod.Put, registered, metadata);

        Assert.True(choice);
        Assert.Equal(HttpStatusCode.OK, updated.StatusCode);
    }

    private static JsonObject MetadataOf(string applicationType, string authMethod) => new()
    {
        [RequestMembers.ApplicationType] = applicationType,
        [RequestMembers.RedirectUris] = new JsonArray(
            applicationType == ApplicationTypes.Native
                ? "com.example.client:/callback"
                : "https://client.example.com/callback"),
        [RequestMembers.GrantTypes] = new JsonArray(GrantTypes.AuthorizationCode),
        [RequestMembers.ResponseTypes] = new JsonArray(ResponseTypes.Code),
        [RequestMembers.TokenEndpointAuthMethod] = authMethod,
    };

    private static async Task<HttpResponseMessage> ManageAsync(
        HttpClient client, HttpMethod method, JsonObject registered, JsonObject? metadata = null)
    {
        using var request = new HttpRequestMessage(method, new Uri(
            registered[ResponseMembers.RegistrationClientUri]!.GetValue<string>(), UriKind.RelativeOrAbsolute));
        request.Headers.Authorization = new AuthenticationHeaderValue(
            TokenTypes.Bearer, registered[ResponseMembers.RegistrationAccessToken]!.GetValue<string>());
        if (metadata is not null)
        {
            var body = metadata.DeepClone().AsObject();
            body[RequestMembers.ClientId] = registered[ResponseMembers.ClientId]!.GetValue<string>();
            request.Content = JsonContent.Create(body);
        }

        return await client.SendAsync(request, TestContext.Current.CancellationToken);
    }

    private static string UnsignedRequestObject(Dictionary<string, string> parameters)
    {
        var header = $$"""{"alg":"{{SigningAlgorithms.None}}"}""";
        return $"{Encode(header)}.{Encode(JsonSerializer.Serialize(parameters))}.";

        static string Encode(string part) => Base64Url.EncodeToString(Encoding.UTF8.GetBytes(part));
    }

    private static async Task<JsonObject> ReadJsonAsync(HttpResponseMessage response)
        => (await response.Content.ReadFromJsonAsync<JsonObject>(TestContext.Current.CancellationToken))!;

    private WebApplicationFactory<Program> HostHolding(string applicationType, string authMethod)
        => Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
            services.PostConfigure<OidcOptions>(options =>
            {
                var template = options.Clients.Single(client => client.ClientId == TestConstants.ConfidentialClientId);
                options.Clients =
                [
                    .. options.Clients,
                    new ClientInfo(ClientId)
                    {
                        ApplicationType = applicationType,
                        TokenEndpointAuthMethod = authMethod,
                        ClientSecrets = authMethod == ClientAuthenticationMethods.None ? null : template.ClientSecrets,
                        RedirectUris = template.RedirectUris,
                        AllowedGrantTypes = [GrantTypes.AuthorizationCode],
                        PkceRequired = false,
                    },
                ];
            })));

    private static HttpClient CreateClientOf(WebApplicationFactory<Program> host)
        => host.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = TestServerAddress.BaseAddress,
        });
}
