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
using Abblix.Oidc.Server.Features.Licensing;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Xunit;
using RequestMembers = Abblix.Oidc.Server.Model.ClientRegistrationRequest.Parameters;
using ResponseMembers = Abblix.Oidc.Server.Model.ClientRegistrationResponse.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

/// <summary>
/// A client whose place under the licensed client count is taken by others keeps its registration: it is read,
/// updated and deleted with its token, and its identifier is not free.
/// </summary>
/// <remarks>
/// Runs apart from the other tests, since what the license check has counted is process-wide.
/// </remarks>
[Collection(nameof(RegistrationBeyondClientLimitTests))]
[CollectionDefinition(nameof(RegistrationBeyondClientLimitTests), DisableParallelization = true)]
public sealed class RegistrationBeyondClientLimitTests(TestFactory factory) : TestBase(factory)
{
    [Fact]
    public async Task A_registration_is_read()
    {
        var client = CreateClient();
        var registered = await RegisterAsync(client);
        using var _ = LicenseTakenByOthers(registered.ClientId);

        Assert.Equal(HttpStatusCode.OK, await SendAsync(client, HttpMethod.Get, registered));
    }

    [Fact]
    public async Task A_registration_is_updated_and_keeps_what_the_host_set()
    {
        var client = CreateClient();
        var registered = await RegisterAsync(client);
        var clients = Factory.Services.GetRequiredService<IClientInfoProvider>();
        var stored = await clients.TryFindClientAsync(registered.ClientId);
        Assert.NotNull(stored);
        await Factory.Services.GetRequiredService<IClientInfoManager>()
            .UpdateClientAsync(stored with { SecurityProfile = ClientSecurityProfile.None });
        using var _ = LicenseTakenByOthers(registered.ClientId);

        var metadata = Metadata("renamed");
        metadata[RequestMembers.ClientId] = registered.ClientId;

        Assert.Equal(HttpStatusCode.OK, await SendAsync(client, HttpMethod.Put, registered, metadata));

        var updated = await clients.TryFindClientAsync(registered.ClientId);
        Assert.Equal("renamed", updated?.ClientName);
        Assert.Equal(ClientSecurityProfile.None, updated?.SecurityProfile);
    }

    [Fact]
    public async Task A_registration_is_deleted()
    {
        var client = CreateClient();
        var registered = await RegisterAsync(client);
        using var _ = LicenseTakenByOthers(registered.ClientId);

        Assert.Equal(HttpStatusCode.NoContent, await SendAsync(client, HttpMethod.Delete, registered));

        Assert.Null(await Factory.Services.GetRequiredService<IClientInfoProvider>()
            .TryFindClientAsync(registered.ClientId));
    }

    [Fact]
    public async Task Its_identifier_is_not_registered_again()
    {
        await using var host = Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
            services.PostConfigure<OidcOptions>(options =>
                options.NewClientOptions = options.NewClientOptions with { AcceptProposedClientId = true })));
        var client = host.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = TestServerAddress.BaseAddress,
        });
        var discovery = await FetchDiscoveryAsync(client);
        var registered = await RegisterAsync(client);
        using var _ = LicenseTakenByOthers(registered.ClientId);

        var metadata = Metadata("another");
        metadata[RequestMembers.ClientId] = registered.ClientId;
        using var response = await client.PostAsJsonAsync(
            discovery.RegistrationEndpoint, metadata, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        var body = await response.Content.ReadFromJsonAsync<JsonObject>(TestContext.Current.CancellationToken);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, body?["error"]?.GetValue<string>());
        Assert.Equal(HttpStatusCode.OK, await SendAsync(client, HttpMethod.Get, registered));
    }

    private sealed record Registration(string ClientId, string AccessToken, Uri ConfigurationUri);

    private static async Task<Registration> RegisterAsync(HttpClient client)
    {
        var body = await RegisterClientAsync(client, await FetchDiscoveryAsync(client), Metadata("registered"));
        return new Registration(
            body[ResponseMembers.ClientId]!.GetValue<string>(),
            body[ResponseMembers.RegistrationAccessToken]!.GetValue<string>(),
            new Uri(body[ResponseMembers.RegistrationClientUri]!.GetValue<string>(), UriKind.RelativeOrAbsolute));
    }

    private static JsonObject Metadata(string name) => new()
    {
        [RequestMembers.ClientName] = name,
        [RequestMembers.RedirectUris] = new JsonArray("https://client.example.com/callback"),
        [RequestMembers.GrantTypes] = new JsonArray(GrantTypes.AuthorizationCode),
        [RequestMembers.ResponseTypes] = new JsonArray(ResponseTypes.Code),
    };

    private static async Task<HttpStatusCode> SendAsync(
        HttpClient client, HttpMethod method, Registration registration, JsonObject? metadata = null)
    {
        using var request = new HttpRequestMessage(method, registration.ConfigurationUri);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", registration.AccessToken);
        if (metadata is not null)
            request.Content = JsonContent.Create(metadata);

        using var response = await client.SendAsync(request, TestContext.Current.CancellationToken);
        return response.StatusCode;
    }

    /// <summary>
    /// Puts the deployment under a license for one client, its places taken by clients served before
    /// <paramref name="clientId"/>, until the scope is disposed.
    /// </summary>
    private static UnlicensedScope LicenseTakenByOthers(string clientId)
    {
        var scope = new UnlicensedScope(new License
        {
            ClientLimit = 1,
            NotBefore = new DateTimeOffset(2000, 1, 1, 0, 0, 0, TimeSpan.Zero),
            ExpiresAt = new DateTimeOffset(2100, 1, 1, 0, 0, 0, TimeSpan.Zero),
        });

        Assert.NotNull(new ClientInfo("served-first").CheckClientLicense());
        Assert.NotNull(new ClientInfo("served-second").CheckClientLicense());
        Assert.Null(new ClientInfo(clientId).CheckClientLicense());

        return scope;
    }
}
