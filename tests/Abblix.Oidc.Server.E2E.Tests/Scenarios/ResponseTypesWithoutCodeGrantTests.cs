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
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Features.ClientInformation;
using Microsoft.Extensions.DependencyInjection;
using RequestMembers = Abblix.Oidc.Server.Model.ClientRegistrationRequest.Parameters;
using ResponseMembers = Abblix.Oidc.Server.Model.ClientRegistrationResponse.Parameters;
using Xunit;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

// RFC 7591 section 2.1: the response type code goes with the authorization_code grant
public class ResponseTypesWithoutCodeGrantTests(TestFactory factory) : TestBase(factory)
{
    private static readonly string[] AssignedByTheServer =
    [
        ResponseMembers.RegistrationClientUri,
        ResponseMembers.RegistrationAccessToken,
        ResponseMembers.ClientSecretExpiresAt,
        ResponseMembers.ClientIdIssuedAt,
    ];

    [Fact]
    public async Task A_client_the_host_gave_no_code_grant_reads_no_response_type_and_sends_it_back()
    {
        var client = CreateClient();
        var registered = await RegisterClientAsync(client, await FetchDiscoveryAsync(client), new JsonObject
        {
            [RequestMembers.RedirectUris] = new JsonArray("https://client.example.com/callback"),
        });
        await RewriteStoredAsync(registered, stored => stored with
        {
            AllowedGrantTypes = [GrantTypes.ClientCredentials],
            AllowedResponseTypes = null,
        });

        var read = await SendAsync(client, registered, HttpMethod.Get);
        foreach (var member in AssignedByTheServer)
            read.Remove(member);
        var updated = await SendAsync(client, registered, HttpMethod.Put, read);

        Assert.Empty(read[RequestMembers.ResponseTypes]!.AsArray());
        Assert.Empty(updated[RequestMembers.ResponseTypes]!.AsArray());
    }

    /// <summary>
    /// Changes the stored client, as a host does in its own client store.
    /// </summary>
    private async Task RewriteStoredAsync(JsonObject registered, Func<ClientInfo, ClientInfo> rewrite)
    {
        var tenant = TestTenant.Of(Factory.Services);
        var clients = Factory.Services.GetRequiredService<IClientInfoManager>();
        var stored = await clients.TryFindRegisteredClientAsync(
            tenant, registered[ResponseMembers.ClientId]!.GetValue<string>());
        Assert.NotNull(stored);
        Assert.True(await clients.TryUpdateClientAsync(
            tenant, stored, stored with { ClientInfo = rewrite(stored.ClientInfo) }));
    }

    private static async Task<JsonObject> SendAsync(
        HttpClient client, JsonObject registered, HttpMethod method, JsonObject? body = null)
    {
        using var request = new HttpRequestMessage(
            method,
            new Uri(registered[ResponseMembers.RegistrationClientUri]!.GetValue<string>(), UriKind.RelativeOrAbsolute));
        request.Headers.Authorization = new AuthenticationHeaderValue(
            TokenTypes.Bearer, registered[ResponseMembers.RegistrationAccessToken]!.GetValue<string>());
        if (body is not null)
            request.Content = JsonContent.Create(body);

        using var response = await client.SendAsync(request, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return (await response.Content.ReadFromJsonAsync<JsonObject>(TestContext.Current.CancellationToken))!;
    }
}
