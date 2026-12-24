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
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Features;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.PairwiseIdentifiers;
using Abblix.Oidc.Server.Features.SecureHttpFetch;
using Abblix.Utils;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Xunit;
using RequestMembers = Abblix.Oidc.Server.Model.ClientRegistrationRequest.Parameters;
using ResponseMembers = Abblix.Oidc.Server.Model.ClientRegistrationResponse.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

/// <summary>
/// The subject type and the sector of a registered client stay as registered (OpenID Connect Core 1.0 section 8.1),
/// and the registration responses return the sector identifier URI an update has to repeat (RFC 7592 section 2.2).
/// </summary>
public class RegisteredClientSectorTests(TestFactory factory) : TestBase(factory)
{
    private const string RedirectUri = "https://client.example.com/callback";
    private const string SameHostRedirectUri = "https://client.example.com/another";
    private const string OtherHostRedirectUri = "https://other.example.net/callback";
    private const string SectorDocumentUri = "https://sector.example.org/redirects.json";

    [Theory]
    [InlineData(SubjectTypes.Pairwise, SubjectTypes.Pairwise, SameHostRedirectUri, HttpStatusCode.OK)]
    [InlineData(SubjectTypes.Pairwise, SubjectTypes.Pairwise, OtherHostRedirectUri, HttpStatusCode.BadRequest)]
    [InlineData(SubjectTypes.Pairwise, SubjectTypes.Public, RedirectUri, HttpStatusCode.BadRequest)]
    [InlineData(SubjectTypes.Public, SubjectTypes.Pairwise, RedirectUri, HttpStatusCode.BadRequest)]
    [InlineData(SubjectTypes.Public, SubjectTypes.Public, OtherHostRedirectUri, HttpStatusCode.OK)]
    public async Task An_update_keeps_the_subject_type_and_the_sector(
        string registeredType, string updatedType, string updatedRedirectUri, HttpStatusCode expected)
    {
        await using var host = CreateHost();
        var client = CreateClientFor(host);
        var registered = await RegisterClientAsync(
            client, await FetchDiscoveryAsync(client), Metadata(registeredType, RedirectUri));

        using var response = await UpdateAsync(client, registered, Metadata(updatedType, updatedRedirectUri));

        Assert.Equal(expected, response.StatusCode);
        if (expected == HttpStatusCode.BadRequest)
            Assert.Equal(ErrorCodes.InvalidClientMetadata, (await ReadJsonAsync(response))["error"]!.GetValue<string>());

        var stored = await host.Services.GetRequiredService<IClientInfoProvider>()
            .TryFindClientAsync(registered[ResponseMembers.ClientId]!.GetValue<string>());
        Assert.Equal(
            expected == HttpStatusCode.OK ? updatedRedirectUri : RedirectUri,
            Assert.Single(Assert.IsType<ClientInfo>(stored).RedirectUris).OriginalString);
    }

    // What decides is the subject type of the stored client and the sector its identifiers are computed under
    [Theory]
    [InlineData(SubjectTypes.Pairwise, null, SubjectTypes.Public, RedirectUri, HttpStatusCode.BadRequest)]
    [InlineData(SubjectTypes.Pairwise, null, SubjectTypes.Pairwise, RedirectUri, HttpStatusCode.OK)]
    [InlineData(SubjectTypes.Pairwise, null, SubjectTypes.Pairwise, OtherHostRedirectUri, HttpStatusCode.BadRequest)]
    [InlineData(SubjectTypes.Public, "client.example.com", SubjectTypes.Pairwise, RedirectUri, HttpStatusCode.BadRequest)]
    [InlineData(SubjectTypes.Public, "client.example.com", SubjectTypes.Public, OtherHostRedirectUri, HttpStatusCode.OK)]
    public async Task An_update_is_compared_with_what_the_stored_client_uses(
        string storedType, string? storedSector, string updatedType, string updatedRedirectUri, HttpStatusCode expected)
    {
        await using var host = CreateHost();
        var client = CreateClientFor(host);
        var registered = await RegisterClientAsync(
            client, await FetchDiscoveryAsync(client), Metadata(storedType, RedirectUri));
        var clientId = registered[ResponseMembers.ClientId]!.GetValue<string>();
        var clients = host.Services.GetRequiredService<IClientInfoProvider>();
        var stored = await clients.TryFindClientAsync(clientId);
        Assert.NotNull(stored);
        await host.Services.GetRequiredService<IClientInfoManager>()
            .UpdateClientAsync(stored with { SectorIdentifier = storedSector });

        using var response = await UpdateAsync(client, registered, Metadata(updatedType, updatedRedirectUri));

        Assert.Equal(expected, response.StatusCode);
        var updated = await clients.TryFindClientAsync(clientId);
        Assert.Equal(storedType, updated?.SubjectType);
        if (expected == HttpStatusCode.OK)
            Assert.Equal("client.example.com", updated?.SectorIdentifier);
    }

    [Fact]
    public async Task A_client_registered_through_a_sector_document_repeats_the_URI_it_is_told()
    {
        await using var host = CreateHost(services =>
            services.Replace(ServiceDescriptor.Singleton<ISecureHttpFetcher>(new SectorDocument())));
        var client = CreateClientFor(host);
        var metadata = Metadata(SubjectTypes.Pairwise, RedirectUri);
        metadata[RequestMembers.SectorIdentifierUri] = SectorDocumentUri;

        var registered = await RegisterClientAsync(client, await FetchDiscoveryAsync(client), metadata);
        Assert.Equal(SectorDocumentUri, SectorUriOf(registered));

        using var readResponse = await SendAsync(client, HttpMethod.Get, registered);
        var read = await ReadJsonAsync(readResponse);
        Assert.Equal(SectorDocumentUri, SectorUriOf(read));

        var repeated = Metadata(SubjectTypes.Pairwise, RedirectUri);
        repeated[RequestMembers.SectorIdentifierUri] = SectorUriOf(read);
        using var updateResponse = await UpdateAsync(client, registered, repeated);

        Assert.Equal(HttpStatusCode.OK, updateResponse.StatusCode);
        Assert.Equal(SectorDocumentUri, SectorUriOf(await ReadJsonAsync(updateResponse)));
    }

    // A client the host stored as pairwise is updated only by a server that can seal its identifiers
    [Theory]
    [InlineData(true, HttpStatusCode.OK)]
    [InlineData(false, HttpStatusCode.BadRequest)]
    public async Task An_update_of_a_pairwise_client_needs_the_key_to_seal_it(bool holdsAKey, HttpStatusCode expected)
    {
        await using var host = CreateHost(holdsAKey: holdsAKey);
        var client = CreateClientFor(host);
        var registered = await RegisterClientAsync(
            client, await FetchDiscoveryAsync(client), Metadata(SubjectTypes.Public, RedirectUri));
        var stored = await host.Services.GetRequiredService<IClientInfoProvider>()
            .TryFindClientAsync(registered[ResponseMembers.ClientId]!.GetValue<string>());
        Assert.NotNull(stored);
        await host.Services.GetRequiredService<IClientInfoManager>().UpdateClientAsync(
            stored with { SubjectType = SubjectTypes.Pairwise, SectorIdentifier = "client.example.com" });

        using var response = await UpdateAsync(client, registered, Metadata(SubjectTypes.Pairwise, RedirectUri));

        Assert.Equal(expected, response.StatusCode);
        if (expected == HttpStatusCode.BadRequest)
            Assert.Equal(ErrorCodes.InvalidClientMetadata, (await ReadJsonAsync(response))["error"]!.GetValue<string>());
    }

    // The shared host holds no pairwise salt, without which it registers no pairwise client
    private WebApplicationFactory<Program> CreateHost(
        Action<IServiceCollection>? configure = null, bool holdsAKey = true)
        => Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
        {
            if (holdsAKey)
            {
                services.AddPairwiseSubjectIdentifiers(
                    new PairwiseSubjectSettings { Salt = Convert.ToBase64String(new byte[32]) });
            }

            configure?.Invoke(services);
        }));

    private static HttpClient CreateClientFor(WebApplicationFactory<Program> host)
        => host.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = TestServerAddress.BaseAddress,
        });

    private static JsonObject Metadata(string subjectType, string redirectUri) => new()
    {
        [RequestMembers.ClientName] = "registered",
        [RequestMembers.RedirectUris] = new JsonArray(redirectUri),
        [RequestMembers.GrantTypes] = new JsonArray(GrantTypes.AuthorizationCode),
        [RequestMembers.ResponseTypes] = new JsonArray(ResponseTypes.Code),
        [RequestMembers.SubjectType] = subjectType,
    };

    private static string? SectorUriOf(JsonObject response)
        => response[ResponseMembers.SectorIdentifierUri]?.GetValue<string>();

    private static Task<HttpResponseMessage> UpdateAsync(HttpClient client, JsonObject registered, JsonObject metadata)
    {
        metadata[RequestMembers.ClientId] = registered[ResponseMembers.ClientId]!.GetValue<string>();
        return SendAsync(client, HttpMethod.Put, registered, metadata);
    }

    private static async Task<HttpResponseMessage> SendAsync(
        HttpClient client, HttpMethod method, JsonObject registered, JsonObject? metadata = null)
    {
        using var request = new HttpRequestMessage(
            method, registered[ResponseMembers.RegistrationClientUri]!.GetValue<string>());
        request.Headers.Authorization = new AuthenticationHeaderValue(
            TokenTypes.Bearer, registered[ResponseMembers.RegistrationAccessToken]!.GetValue<string>());
        if (metadata is not null)
            request.Content = JsonContent.Create(metadata);

        return await client.SendAsync(request, TestContext.Current.CancellationToken);
    }

    private static async Task<JsonObject> ReadJsonAsync(HttpResponseMessage response) =>
        JsonNode.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))!.AsObject();

    // The document the sector's host publishes
    private sealed class SectorDocument : ISecureHttpFetcher
    {
        public Task<Result<T, OidcError>> FetchAsync<T>(Uri uri)
        {
            Assert.Equal(SectorDocumentUri, uri.OriginalString);
            return Task.FromResult<Result<T, OidcError>>((T)(object)new[] { new Uri(RedirectUri) });
        }
    }
}
