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
using System.Text;
using System.Text.Json.Nodes;
using System.Web;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.Model;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Model;
using Microsoft.Extensions.DependencyInjection;
using Xunit;
using RequestMembers = Abblix.Oidc.Server.Model.ClientRegistrationRequest.Parameters;
using ResponseMembers = Abblix.Oidc.Server.Model.ClientRegistrationResponse.Parameters;
using ResponseParameters = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

public class ClientUpdateAuthenticationMethodTests(TestFactory factory) : TestBase(factory)
{
    // RFC 7592 section 2.2 replaces the metadata, not the secret, so a method the stored secret cannot
    // serve is refused. A hash and an encrypted copy are stored, so basic and jwt share one secret.
    [Theory]
    [InlineData(ClientAuthenticationMethods.None, ClientAuthenticationMethods.ClientSecretPost, false)]
    [InlineData(ClientAuthenticationMethods.ClientSecretBasic, ClientAuthenticationMethods.ClientSecretJwt, true)]
    [InlineData(ClientAuthenticationMethods.ClientSecretJwt, ClientAuthenticationMethods.ClientSecretJwt, true)]
    [InlineData(ClientAuthenticationMethods.ClientSecretJwt, ClientAuthenticationMethods.ClientSecretBasic, true)]
    public async Task An_update_moves_a_client_only_to_a_method_its_secret_serves(
        string registeredMethod, string updatedMethod, bool served)
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var metadata = new JsonObject
        {
            [RequestMembers.ClientName] = $"method-{registeredMethod}-{updatedMethod}",
            [RequestMembers.GrantTypes] = new JsonArray(GrantTypes.ClientCredentials),
            [RequestMembers.ResponseTypes] = new JsonArray(),
            [RequestMembers.TokenEndpointAuthMethod] = registeredMethod,
        };

        // A client authenticating with none may not hold the client credentials grant (RFC 6749 section 4.4), so the
        // public one is registered for the authorization code grant instead
        if (registeredMethod == ClientAuthenticationMethods.None)
        {
            metadata[RequestMembers.GrantTypes] = new JsonArray(GrantTypes.AuthorizationCode);
            metadata[RequestMembers.ResponseTypes] = new JsonArray(ResponseTypes.Code);
            metadata[RequestMembers.RedirectUris] = new JsonArray("https://client.example.com/callback");
        }

        var registered = await RegisterClientAsync(client, discovery, metadata);
        var clientId = registered[ResponseMembers.ClientId]!.GetValue<string>();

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
        var updatedBody = await ReadJsonAsync(updated);

        if (!served)
        {
            Assert.True(updated.StatusCode == HttpStatusCode.BadRequest, $"{(int)updated.StatusCode}");
            Assert.Equal(
                ErrorCodes.InvalidClientMetadata,
                updatedBody[ErrorResponse.Parameters.Error]!.GetValue<string>());
            return;
        }

        Assert.True(
            updated.StatusCode == HttpStatusCode.OK,
            $"{(int)updated.StatusCode}: {updatedBody[ErrorResponse.Parameters.ErrorDescription]}");

        var secret = registered[ResponseMembers.ClientSecret]!.GetValue<string>();
        var form = new Dictionary<string, string> { [TokenRequest.Parameters.GrantType] = GrantTypes.ClientCredentials };
        if (updatedMethod == ClientAuthenticationMethods.ClientSecretJwt)
        {
            form[ClientRequest.Parameters.ClientAssertionType] = ClientAssertionTypes.JwtBearer;
            form[ClientRequest.Parameters.ClientAssertion] = await ClientSecretJwtAssertion.IssueWithSecretAsync(
                clientId, secret, discovery.Issuer.OriginalString);
        }

        using var token = new HttpRequestMessage(HttpMethod.Post, discovery.TokenEndpoint)
        {
            Content = new FormUrlEncodedContent(form),
        };
        if (updatedMethod != ClientAuthenticationMethods.ClientSecretJwt)
        {
            token.Headers.Authorization = new AuthenticationHeaderValue(
                TokenTypes.Basic, Convert.ToBase64String(Encoding.UTF8.GetBytes($"{clientId}:{secret}")));
        }
        using var tokenResponse = await client.SendAsync(token, TestContext.Current.CancellationToken);

        // The token response carries the access token, so only the error is quoted
        Assert.True(
            tokenResponse.StatusCode == HttpStatusCode.OK,
            $"{(int)tokenResponse.StatusCode}: {(await ReadJsonAsync(tokenResponse))[ErrorResponse.Parameters.Error]}");
    }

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
        var (registered, status, _) = await RegisterAndUpdateAsync(
            client, discovery, registeredMethod, updatedMethod,
            stored => stored with { CrossClientSubjectTokenExchange = CrossClientSubjectTokenExchange.Any });
        Assert.Equal(HttpStatusCode.OK, status);

        var anothers = await ObtainConfidentialOfflineTokensAsync(client, discovery);
        var form = new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.TokenExchange,
            [TokenRequest.Parameters.SubjectToken] = anothers[TokenResponse.Parameters.AccessToken]!.GetValue<string>(),
            [TokenRequest.Parameters.SubjectTokenType] = TokenExchangeTokenTypes.AccessToken,
            [ClientRequest.Parameters.ClientId] = registered[ResponseMembers.ClientId]!.GetValue<string>(),
        };
        if (updatedMethod != ClientAuthenticationMethods.None)
            form[ClientRequest.Parameters.ClientSecret] = registered[ResponseMembers.ClientSecret]!.GetValue<string>();

        using var exchanged = await client.PostAsync(
            discovery.TokenEndpoint, new FormUrlEncodedContent(form), TestContext.Current.CancellationToken);
        var error = (await ReadJsonAsync(exchanged))[ErrorResponse.Parameters.Error]?.GetValue<string>();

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
        var (registered, status, _) = await RegisterAndUpdateAsync(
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

    // The registration a client reads back states what the host gave it, and an update may repeat it.
    [Theory]
    [InlineData(ClientAuthenticationMethods.ClientSecretPost, ClientAuthenticationMethods.None, "allowed", null)]
    [InlineData(ClientAuthenticationMethods.ClientSecretPost, ClientAuthenticationMethods.None, null, "consent_required")]
    [InlineData(ClientAuthenticationMethods.ClientSecretPost, ClientAuthenticationMethods.ClientSecretPost, "allowed", "allowed")]
    [InlineData(ClientAuthenticationMethods.None, ClientAuthenticationMethods.None, "allowed", "allowed")]
    public async Task A_client_that_becomes_public_receives_offline_access_as_a_newly_registered_one(
        string registeredMethod, string updatedMethod, string? sent, string? expected)
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var (_, status, answer) = await RegisterAndUpdateAsync(
            client, discovery, registeredMethod, updatedMethod,
            stored => stored with { OfflineAccess = OfflineAccess.Allowed },
            sent);

        Assert.Equal(expected, answer[RequestMembers.OfflineAccess]?.GetValue<string>());
        Assert.Equal(
            expected is null ? ErrorCodes.InvalidClientMetadata : null,
            answer[ErrorResponse.Parameters.Error]?.GetValue<string>());
        Assert.Equal(expected is null ? HttpStatusCode.BadRequest : HttpStatusCode.OK, status);
    }

    private async Task<(JsonObject Registered, HttpStatusCode Status, JsonObject Answer)> RegisterAndUpdateAsync(
        HttpClient client,
        DiscoveryDocument discovery,
        string registeredMethod,
        string updatedMethod,
        Func<ClientInfo, ClientInfo> setByTheHost,
        string? offlineAccess = null)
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

        var tenant = TestTenant.Of(Factory.Services);
        var clients = Factory.Services.GetRequiredService<IClientInfoManager>();
        var stored = await clients.TryFindRegisteredClientAsync(tenant, clientId);
        Assert.True(await clients.TryUpdateClientAsync(
            tenant, stored!, stored! with { ClientInfo = setByTheHost(stored.ClientInfo) }));

        metadata[RequestMembers.ClientId] = clientId;
        metadata[RequestMembers.TokenEndpointAuthMethod] = updatedMethod;
        if (offlineAccess != null)
            metadata[RequestMembers.OfflineAccess] = offlineAccess;
        using var update = new HttpRequestMessage(
            HttpMethod.Put, registered[ResponseMembers.RegistrationClientUri]!.GetValue<string>())
        {
            Content = JsonContent.Create(metadata),
        };
        update.Headers.Authorization = new AuthenticationHeaderValue(
            TokenTypes.Bearer, registered[ResponseMembers.RegistrationAccessToken]!.GetValue<string>());
        using var updated = await client.SendAsync(update, TestContext.Current.CancellationToken);
        return (registered, updated.StatusCode, await ReadJsonAsync(updated));
    }

    private static async Task<JsonObject> ReadJsonAsync(HttpResponseMessage response) =>
        JsonNode.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))!.AsObject();
}
