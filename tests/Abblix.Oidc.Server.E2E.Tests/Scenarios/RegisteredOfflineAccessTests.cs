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
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Features.ClientInformation;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Xunit;
using RequestMembers = Abblix.Oidc.Server.Model.ClientRegistrationRequest.Parameters;
using ResponseMembers = Abblix.Oidc.Server.Model.ClientRegistrationResponse.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

/// <summary>
/// Offline access is the host's grant: a registering client gets what the host gives new clients or less, an update
/// not stating it takes the same, and every response returns what the client has.
/// </summary>
public class RegisteredOfflineAccessTests(TestFactory factory) : TestBase(factory)
{
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task An_update_not_stating_offline_access_takes_what_the_host_grants(bool granted)
    {
        await using var host = HostGranting(granted);
        var client = ClientOf(host);
        var registered = await RegisterAsync(client, stated: null);
        await SetAsync(host, registered, !granted);

        Assert.Equal(HttpStatusCode.OK, await UpdateAsync(client, registered, stated: null));

        Assert.Equal(granted, await GrantedAsync(host, registered));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Every_response_returns_the_offline_access_the_client_has(bool stated)
    {
        await using var host = HostGranting(offlineAccess: true);
        var client = ClientOf(host);

        var registered = await RegisterAsync(client, stated);
        Assert.Equal(stated, Returned(registered));

        using var read = Management(HttpMethod.Get, registered);
        using var readResponse = await client.SendAsync(read, TestContext.Current.CancellationToken);
        Assert.Equal(stated, Returned(await BodyAsync(readResponse)));

        using var update = Update(registered, !stated);
        using var updateResponse = await client.SendAsync(update, TestContext.Current.CancellationToken);
        Assert.Equal(!stated, Returned(await BodyAsync(updateResponse)));
    }

    [Theory]
    [InlineData(true, null, true)]
    [InlineData(true, false, false)]
    [InlineData(false, null, false)]
    [InlineData(false, false, false)]
    public async Task A_registration_gets_what_the_host_grants_or_less(bool granted, bool? stated, bool expected)
    {
        await using var host = HostGranting(granted);

        var registered = await RegisterAsync(ClientOf(host), stated);

        Assert.Equal(expected, await GrantedAsync(host, registered));
    }

    [Fact]
    public async Task A_registration_asking_for_more_than_the_host_grants_is_refused()
    {
        await using var host = HostGranting(offlineAccess: false);
        var client = ClientOf(host);
        var discovery = await FetchDiscoveryAsync(client);

        using var response = await client.PostAsJsonAsync(
            discovery.RegistrationEndpoint, Metadata(stated: true), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        var body = await response.Content.ReadFromJsonAsync<JsonObject>(TestContext.Current.CancellationToken);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, body?["error"]?.GetValue<string>());
    }

    [Theory]
    [InlineData(true, HttpStatusCode.OK)]
    [InlineData(false, HttpStatusCode.BadRequest)]
    public async Task An_update_asking_for_offline_access_keeps_it_only_for_a_client_that_has_it(
        bool has, HttpStatusCode expected)
    {
        await using var host = HostGranting(offlineAccess: false);
        var client = ClientOf(host);
        var registered = await RegisterAsync(client, stated: null);
        await SetAsync(host, registered, has);

        Assert.Equal(expected, await UpdateAsync(client, registered, stated: true));

        Assert.Equal(has, await GrantedAsync(host, registered));
    }

    // The host gave it to a client that authenticates, so one that becomes public asks as a new client asks.
    [Theory]
    [InlineData(ClientAuthenticationMethods.ClientSecretPost, ClientAuthenticationMethods.None, true, HttpStatusCode.BadRequest, true)]
    [InlineData(ClientAuthenticationMethods.ClientSecretPost, ClientAuthenticationMethods.None, null, HttpStatusCode.OK, false)]
    [InlineData(ClientAuthenticationMethods.ClientSecretPost, ClientAuthenticationMethods.ClientSecretPost, true, HttpStatusCode.OK, true)]
    [InlineData(ClientAuthenticationMethods.None, ClientAuthenticationMethods.None, true, HttpStatusCode.OK, true)]
    public async Task A_client_that_becomes_public_receives_offline_access_as_a_newly_registered_one(
        string registeredMethod, string updatedMethod, bool? stated, HttpStatusCode expected, bool has)
    {
        await using var host = HostGranting(offlineAccess: false);
        var client = ClientOf(host);
        var registered = await RegisterAsync(client, stated: null, registeredMethod);
        await SetAsync(host, registered, allowed: true);

        Assert.Equal(expected, await UpdateAsync(client, registered, stated, updatedMethod));

        Assert.Equal(has, await GrantedAsync(host, registered));
    }

    private WebApplicationFactory<Program> HostGranting(bool offlineAccess)
        => Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
            services.PostConfigure<OidcOptions>(options =>
                options.NewClientOptions.OfflineAccessAllowed = offlineAccess)));

    private static HttpClient ClientOf(WebApplicationFactory<Program> host)
        => host.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = TestServerAddress.BaseAddress,
        });

    private static async Task<JsonObject> RegisterAsync(HttpClient client, bool? stated, string? method = null)
        => await RegisterClientAsync(client, await FetchDiscoveryAsync(client), Metadata(stated, method));

    private static async Task<HttpStatusCode> UpdateAsync(
        HttpClient client, JsonObject registered, bool? stated, string? method = null)
    {
        using var request = Update(registered, stated, method);
        using var response = await client.SendAsync(request, TestContext.Current.CancellationToken);
        return response.StatusCode;
    }

    private static HttpRequestMessage Update(JsonObject registered, bool? stated, string? method = null)
    {
        var metadata = Metadata(stated, method);
        metadata[RequestMembers.ClientId] = IdOf(registered);
        var request = Management(HttpMethod.Put, registered);
        request.Content = JsonContent.Create(metadata);
        return request;
    }

    private static HttpRequestMessage Management(HttpMethod method, JsonObject registered)
        => new(method, registered[ResponseMembers.RegistrationClientUri]!.GetValue<string>())
        {
            Headers =
            {
                Authorization = new AuthenticationHeaderValue(
                    TokenTypes.Bearer, registered[ResponseMembers.RegistrationAccessToken]!.GetValue<string>()),
            },
        };

    private static async Task<JsonObject> BodyAsync(HttpResponseMessage response)
        => (await response.Content.ReadFromJsonAsync<JsonObject>(TestContext.Current.CancellationToken))!;

    private static bool? Returned(JsonObject response)
        => response[RequestMembers.OfflineAccessAllowed]?.GetValue<bool>();

    private static async Task SetAsync(WebApplicationFactory<Program> host, JsonObject registered, bool allowed)
    {
        var stored = await host.Services.GetRequiredService<IClientInfoProvider>().TryFindClientAsync(IdOf(registered));
        Assert.NotNull(stored);
        await host.Services.GetRequiredService<IClientInfoManager>()
            .UpdateClientAsync(stored with { OfflineAccessAllowed = allowed });
    }

    private static async Task<bool?> GrantedAsync(WebApplicationFactory<Program> host, JsonObject registered)
        => (await host.Services.GetRequiredService<IClientInfoProvider>().TryFindClientAsync(IdOf(registered)))
            ?.OfflineAccessAllowed;

    private static string IdOf(JsonObject registered) => registered[ResponseMembers.ClientId]!.GetValue<string>();

    private static JsonObject Metadata(bool? stated, string? method = null)
    {
        var metadata = new JsonObject
        {
            [RequestMembers.ClientName] = "registered",
            [RequestMembers.RedirectUris] = new JsonArray("https://client.example.com/callback"),
            [RequestMembers.GrantTypes] = new JsonArray(GrantTypes.AuthorizationCode, GrantTypes.RefreshToken),
            [RequestMembers.ResponseTypes] = new JsonArray(ResponseTypes.Code),
        };
        if (stated is { } value)
            metadata[RequestMembers.OfflineAccessAllowed] = value;
        if (method != null)
            metadata[RequestMembers.TokenEndpointAuthMethod] = method;

        return metadata;
    }
}
