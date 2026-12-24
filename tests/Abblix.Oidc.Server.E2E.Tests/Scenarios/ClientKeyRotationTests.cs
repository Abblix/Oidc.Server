// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Nodes;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.Model;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.SecureHttpFetch;
using Abblix.Oidc.Server.Model;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Xunit;
using RegistrationMembers = Abblix.Oidc.Server.Model.ClientRegistrationRequest.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

/// <summary>
/// A client that publishes its keys at a jwks_uri authenticates with a key it has just published there, as OpenID
/// Connect Core 1.0 section 10.1.1 describes, and the published set is not read for every key a request names.
/// </summary>
public class ClientKeyRotationTests(TestFactory factory) : TestBase(factory)
{
    private static readonly Uri JwksUri = new("https://client.example.com/jwks.json");

    private static readonly IServiceProvider JwtServices = new ServiceCollection()
        .AddSingleton(TimeProvider.System)
        .AddLogging()
        .AddJsonWebTokens()
        .BuildServiceProvider();

    [Fact]
    public async Task AKeyPublishedAfterTheSetWasRead_AuthenticatesTheClient()
    {
        var published = new PublishedKeys(NewKey());
        await using var application = Start(published);
        var (client, discovery, clientId) = await RegisterAsync(application);
        await AssertAuthenticatedAsync(client, discovery, clientId, published.Key);

        published.Key = NewKey();

        await AssertAuthenticatedAsync(client, discovery, clientId, published.Key);
    }

    [Fact]
    public async Task KeysNobodyPublished_ReadTheSetOnceMore_AndLeaveThePublishedKeyWorking()
    {
        var published = new PublishedKeys(NewKey());
        await using var application = Start(published);
        var (client, discovery, clientId) = await RegisterAsync(application);
        await AssertAuthenticatedAsync(client, discovery, clientId, published.Key);
        var readBefore = published.Reads;

        for (var attempt = 0; attempt < 5; attempt++)
        {
            var refused = await RequestTokenAsync(client, discovery, clientId, NewKey());
            Assert.Equal(HttpStatusCode.Unauthorized, refused.StatusCode);
        }

        await AssertAuthenticatedAsync(client, discovery, clientId, published.Key);
        Assert.Equal(1, published.Reads - readBefore);
    }

    /// <summary>
    /// The limit is the host's to set, so turned off every key a request names reaches the published set.
    /// </summary>
    [Fact]
    public async Task WithTheIntervalOff_EveryUnknownKeyReadsTheSet()
    {
        var published = new PublishedKeys(NewKey());
        await using var application = Start(published, fetch => fetch.RefetchInterval = TimeSpan.Zero);
        var (client, discovery, clientId) = await RegisterAsync(application);
        await AssertAuthenticatedAsync(client, discovery, clientId, published.Key);
        var readBefore = published.Reads;

        await RequestTokenAsync(client, discovery, clientId, NewKey());
        var readByTheFirst = published.Reads;
        await RequestTokenAsync(client, discovery, clientId, NewKey());

        Assert.InRange(readByTheFirst, readBefore + 1, int.MaxValue);
        Assert.InRange(published.Reads, readByTheFirst + 1, int.MaxValue);
    }

    /// <summary>
    /// A host's own key provider written without the refetch keeps answering with the keys it gives.
    /// </summary>
    [Fact]
    public async Task AHostsOwnProvider_KeepsAnsweringWithItsKeys()
    {
        var key = NewKey();
        await using var application = Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
            services.Replace(ServiceDescriptor.Singleton<IClientKeysProvider>(new HostKeys(key)))));
        var (client, discovery, clientId) = await RegisterAsync(application);

        await AssertAuthenticatedAsync(client, discovery, clientId, key);
        var refused = await RequestTokenAsync(client, discovery, clientId, NewKey());
        Assert.Equal(HttpStatusCode.Unauthorized, refused.StatusCode);
    }

    private sealed class HostKeys(JsonWebKey key) : IClientKeysProvider
    {
        public IAsyncEnumerable<JsonWebKey> GetEncryptionKeys(ClientInfo clientInfo)
            => AsyncEnumerable.Empty<JsonWebKey>();

        public IAsyncEnumerable<JsonWebKey> GetSigningKeys(ClientInfo clientInfo)
            => new[] { key.Sanitize(false) }.ToAsyncEnumerable();
    }

    private static JsonWebKey NewKey() => JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature);

    private WebApplicationFactory<Program> Start(
        PublishedKeys published, Action<SecureHttpFetchOptions>? configure = null)
        => Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services => services
            .Configure(configure ?? (_ => { }))
            .AddHttpClient(SecureFetchTransport.HttpClientName)
            .AddHttpMessageHandler(() => new PublishedKeysHandler(published))));

    private static async Task<(HttpClient Client, DiscoveryDocument Discovery, string ClientId)> RegisterAsync(
        WebApplicationFactory<Program> application)
    {
        var client = application.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = TestServerAddress.BaseAddress,
        });
        var discovery = await FetchDiscoveryAsync(client);
        var registered = await RegisterClientAsync(client, discovery, new JsonObject
        {
            [RegistrationMembers.RedirectUris] = new JsonArray { TestConstants.RedirectUri },
            [RegistrationMembers.GrantTypes] = new JsonArray { GrantTypes.ClientCredentials },
            [RegistrationMembers.ResponseTypes] = new JsonArray(),
            [RegistrationMembers.TokenEndpointAuthMethod] = ClientAuthenticationMethods.PrivateKeyJwt,
            [RegistrationMembers.JwksUri] = JwksUri.OriginalString,
        });
        return (client, discovery, registered[RegistrationMembers.ClientId]!.GetValue<string>());
    }

    private static async Task AssertAuthenticatedAsync(
        HttpClient client, DiscoveryDocument discovery, string clientId, JsonWebKey key)
    {
        var response = await RequestTokenAsync(client, discovery, clientId, key);
        Assert.True(
            response.StatusCode == HttpStatusCode.OK,
            $"{(int)response.StatusCode}: " +
            await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
    }

    private static async Task<HttpResponseMessage> RequestTokenAsync(
        HttpClient client, DiscoveryDocument discovery, string clientId, JsonWebKey key)
    {
        var now = TimeProvider.System.GetUtcNow();
        var assertion = await JwtServices.GetRequiredService<IJsonWebTokenCreator>().IssueAsync(
            new JsonWebToken
            {
                Header = { Algorithm = SigningAlgorithms.RS256, KeyId = key.KeyId },
                Payload =
                {
                    JwtId = Guid.NewGuid().ToString("N"),
                    Issuer = clientId,
                    Subject = clientId,
                    Audiences = [discovery.TokenEndpoint.OriginalString],
                    IssuedAt = now,
                    ExpiresAt = now + TimeSpan.FromMinutes(1),
                },
            },
            key);

        return await client.PostAsync(
            discovery.TokenEndpoint,
            new FormUrlEncodedContent(new Dictionary<string, string>
            {
                [TokenRequest.Parameters.GrantType] = GrantTypes.ClientCredentials,
                [ClientRequest.Parameters.ClientId] = clientId,
                [ClientRequest.Parameters.ClientAssertionType] = ClientAssertionTypes.JwtBearer,
                [ClientRequest.Parameters.ClientAssertion] = assertion,
            }),
            TestContext.Current.CancellationToken);
    }

    /// <summary>The key set the client publishes, holding its current key alone.</summary>
    private sealed class PublishedKeys(JsonWebKey key)
    {
        private int _reads;

        public JsonWebKey Key { get; set; } = key;

        public int Reads => Volatile.Read(ref _reads);

        public JsonNode Read()
        {
            Interlocked.Increment(ref _reads);
            return JsonSerializer.SerializeToNode(new JsonWebKeySet([Key.Sanitize(false)]))!;
        }
    }

    private sealed class PublishedKeysHandler(PublishedKeys published) : DelegatingHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Assert.Equal(JwksUri, request.RequestUri);
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                RequestMessage = request,
                Content = JsonContent.Create(published.Read()),
            });
        }
    }
}
