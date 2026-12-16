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
using Abblix.Oidc.Server.E2E.Tests.Model;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.Endpoints.Introspection.Interfaces;
using Abblix.Oidc.Server.Model;
using Xunit;
using RequestMembers = Abblix.Oidc.Server.Model.ClientRegistrationRequest.Parameters;
using ResponseMembers = Abblix.Oidc.Server.Model.ClientRegistrationResponse.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

// A registration access token carries no expiry; RFC 7009 section 2.1 has a revoked token "not be used again".
public class RegistrationAccessTokenRevocationTests(TestFactory factory) : TestBase(factory)
{
    [Fact]
    public async Task The_owner_revoking_its_registration_access_token_can_no_longer_read_with_it()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var registration = await RegisterAsync(client, discovery);

        var revocation = await RevokeAsync(
            client, discovery, registration.AccessToken, registration.ClientId, registration.ClientSecret);
        Assert.Equal(HttpStatusCode.OK, revocation.StatusCode);

        var read = await ReadAsync(client, registration.ConfigurationUri, registration.AccessToken);
        Assert.Equal(HttpStatusCode.Unauthorized, read.StatusCode);
    }

    [Fact]
    public async Task Another_client_revoking_a_registration_access_token_leaves_it_working()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var registration = await RegisterAsync(client, discovery);

        var revocation = await RevokeAsync(client, discovery, registration.AccessToken, TestConstants.EmptyAllowlistClientId);
        Assert.Equal(HttpStatusCode.OK, revocation.StatusCode);

        var read = await ReadAsync(client, registration.ConfigurationUri, registration.AccessToken);
        Assert.Equal(HttpStatusCode.OK, read.StatusCode);
    }

    // RFC 7592 section 2.2: an update replaces the token, so revoking the replaced one leaves the current one working.
    [Fact]
    public async Task The_owner_revoking_a_replaced_registration_access_token_leaves_the_current_one_working()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var registration = await RegisterAsync(client, discovery);

        var update = new HttpRequestMessage(HttpMethod.Put, registration.ConfigurationUri);
        update.Headers.Authorization = new AuthenticationHeaderValue(TokenTypes.Bearer, registration.AccessToken);
        var metadata = Metadata();
        metadata[RequestMembers.ClientId] = registration.ClientId;
        update.Content = JsonContent.Create(metadata);
        var updated = await client.SendAsync(update, TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.OK, updated.StatusCode);
        var current = JsonNode.Parse(await updated.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))!
            [ResponseMembers.RegistrationAccessToken]!.GetValue<string>();
        Assert.NotEqual(registration.AccessToken, current);

        var revocation = await RevokeAsync(
            client, discovery, registration.AccessToken, registration.ClientId, registration.ClientSecret);
        Assert.Equal(HttpStatusCode.OK, revocation.StatusCode);

        var read = await ReadAsync(client, registration.ConfigurationUri, current);
        Assert.Equal(HttpStatusCode.OK, read.StatusCode);
    }

    // Introspection judges the token as the client configuration endpoint does (RFC 7662 section 2.2, RFC 7592 section
    // 5). The caller is a protected resource, since a deleted client cannot authenticate itself.
    [Theory]
    [InlineData(RegistrationEnd.None, true)]
    [InlineData(RegistrationEnd.Revoked, false)]
    [InlineData(RegistrationEnd.Replaced, false)]
    [InlineData(RegistrationEnd.Deleted, false)]
    public async Task A_registration_access_token_is_introspected_active_only_while_its_registration_holds_it(
        RegistrationEnd end, bool active)
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var registration = await RegisterAsync(client, discovery);

        switch (end)
        {
            case RegistrationEnd.None:
                break;

            case RegistrationEnd.Revoked:
                Assert.Equal(HttpStatusCode.OK, (await RevokeAsync(
                    client, discovery, registration.AccessToken, registration.ClientId, registration.ClientSecret)).StatusCode);
                break;

            case RegistrationEnd.Replaced:
                Assert.Equal(HttpStatusCode.OK, (await ReadAsync(
                    client, registration.ConfigurationUri, registration.AccessToken, HttpMethod.Put, registration.ClientId)).StatusCode);
                break;

            case RegistrationEnd.Deleted:
                Assert.Equal(HttpStatusCode.NoContent, (await ReadAsync(
                    client, registration.ConfigurationUri, registration.AccessToken, HttpMethod.Delete)).StatusCode);
                break;

            default:
                throw new ArgumentOutOfRangeException(nameof(end), end, null);
        }

        var introspection = await IntrospectAsync(
            client, discovery, registration.AccessToken, TestConstants.UnrestrictedClientId);

        Assert.Equal(active, introspection[IntrospectionSuccess.Parameters.Active]!.GetValue<bool>());
    }

    public enum RegistrationEnd
    {
        None,
        Revoked,
        Replaced,
        Deleted,
    }

    private sealed record Registration(string ClientId, string ClientSecret, string AccessToken, Uri ConfigurationUri);

    // The secret travels in the body, so the revocation request names the client as the test clients are named.
    private static JsonObject Metadata() => new()
    {
        [RequestMembers.RedirectUris] = new JsonArray(TestConstants.RedirectUri),
        [RequestMembers.TokenEndpointAuthMethod] = ClientAuthenticationMethods.ClientSecretPost,
    };

    private static async Task<Registration> RegisterAsync(HttpClient client, DiscoveryDocument discovery)
    {
        var registered = await RegisterClientAsync(client, discovery, Metadata());
        return new Registration(
            registered[ResponseMembers.ClientId]!.GetValue<string>(),
            registered[ResponseMembers.ClientSecret]!.GetValue<string>(),
            registered[ResponseMembers.RegistrationAccessToken]!.GetValue<string>(),
            new Uri(registered[ResponseMembers.RegistrationClientUri]!.GetValue<string>(), UriKind.RelativeOrAbsolute));
    }

    private static async Task<HttpResponseMessage> RevokeAsync(
        HttpClient client, DiscoveryDocument discovery, string token, string clientId, string clientSecret) =>
        await FormPostHelpers.PostFormAsync(client, discovery.RevocationEndpoint!, new Dictionary<string, string>
        {
            [RevocationRequest.Parameters.Token] = token,
            [ClientRequest.Parameters.ClientId] = clientId,
            [ClientRequest.Parameters.ClientSecret] = clientSecret,
        });

    private static async Task<HttpResponseMessage> ReadAsync(
        HttpClient client,
        Uri configurationUri,
        string accessToken,
        HttpMethod? method = null,
        string? clientId = null)
    {
        using var request = new HttpRequestMessage(method ?? HttpMethod.Get, configurationUri);
        request.Headers.Authorization = new AuthenticationHeaderValue(TokenTypes.Bearer, accessToken);
        if (clientId is not null)
        {
            var metadata = Metadata();
            metadata[RequestMembers.ClientId] = clientId;
            request.Content = JsonContent.Create(metadata);
        }

        return await client.SendAsync(request, TestContext.Current.CancellationToken);
    }
}
