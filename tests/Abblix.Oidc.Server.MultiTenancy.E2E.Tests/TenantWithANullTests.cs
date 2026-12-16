// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Abblix.Jwt;
using Abblix.Oidc.Server.AspNetCore.MultiTenancy;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Consents;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.MinimalApi;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace Abblix.Oidc.Server.MultiTenancy.E2E.Tests;

// A database row or a configuration file can hold a null where the tenant definition declares a value.
public sealed class TenantWithANullTests
{
    private const string Host = "https://auth.example.com";
    private const string Acme = "acme";
    private const string Globex = "globex";
    private const string ClientId = "web";

    [Theory]
    [InlineData("Resources", "[{}]")]
    [InlineData("Resources", """[{"Resource":null}]""")]
    [InlineData("Resources", "[null]")]
    [InlineData("Clients", "null")]
    [InlineData("Clients", "[null]")]
    [InlineData("Clients/0/ClientSecrets", "[null]")]
    [InlineData("Clients/0/RedirectUris", "null")]
    [InlineData("Clients/0/RedirectUris", "[null]")]
    [InlineData("Clients/0/PostLogoutRedirectUris", "null")]
    [InlineData("Clients/0/AllowedGrantTypes", "[null]")]
    [InlineData("Clients/0/AllowedScopes", "[null]")]
    [InlineData("Clients/0/TokenEndpointAuthMethod", "null")]
    [InlineData("Scopes", "[null]")]
    [InlineData("SigningKeys", "null")]
    public async Task ATenantOfTheStoreWithANull_IsLeftOut_AndTheOthersAreServed(string path, string value)
    {
        var ct = TestContext.Current.CancellationToken;
        var store = new MemoryTenantStore();
        await store.AddAsync(Tenant(Acme), ct);
        await store.AddAsync(FromStoredJson(Tenant(Globex), path, value), ct);

        await using var app = Build(services => services.AddSingleton<ITenantStore>(store), _ => { });
        await app.StartAsync(ct);
        using var http = app.GetTestClient();

        using var acme = await http.GetAsync(Discovery(Acme), ct);
        using var globex = await http.GetAsync(Discovery(Globex), ct);

        Assert.Equal(HttpStatusCode.OK, acme.StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, globex.StatusCode);
    }

    [Fact]
    public async Task ATenantRefusedForANull_KeepsItsAddressFromAnother()
    {
        var ct = TestContext.Current.CancellationToken;
        var store = new MemoryTenantStore();
        await store.AddAsync(Tenant(Acme), ct);
        await store.AddAsync(FromStoredJson(Tenant(Globex), "Clients/0/RedirectUris", "null"), ct);

        await using var app = Build(
            services => services.AddSingleton<ITenantStore>(store).AddSingleton<ITenantStoreWriter>(store),
            _ => { });
        await app.StartAsync(ct);

        var impostor = Tenant("initech");
        impostor = new TenantDefinition
        {
            Id = impostor.Id,
            Issuer = new Uri($"{Host}/tenants/{Globex}"),
            Clients = impostor.Clients,
            SigningKeys = impostor.SigningKeys,
        };
        var created = await app.Services.GetRequiredService<ITenantManager>().CreateAsync(impostor, ct);

        Assert.True(created.TryGetFailure(out var refusal));
        Assert.Equal(TenantChangeRefusalReason.Invalid, refusal.Reason);

        await store.AddAsync(impostor, ct);
        await app.Services.GetRequiredService<StoreTenantCatalog>().RefreshAsync(ct);
        using var http = app.GetTestClient();
        using var globex = await http.GetAsync(Discovery(Globex), ct);
        using var acme = await http.GetAsync(Discovery(Acme), ct);

        Assert.Equal(HttpStatusCode.NotFound, globex.StatusCode);
        Assert.Equal(HttpStatusCode.OK, acme.StatusCode);
    }

    // The control: with nothing replaced the same JSON serves both tenants.
    [Fact]
    public async Task TheStoredJsonWithNoNull_ServesBothTenants()
    {
        var ct = TestContext.Current.CancellationToken;
        var store = new MemoryTenantStore();
        await store.AddAsync(Tenant(Acme), ct);
        await store.AddAsync(JsonSerializer.SerializeToNode(Tenant(Globex))!.Deserialize<TenantDefinition>()!, ct);

        await using var app = Build(services => services.AddSingleton<ITenantStore>(store), _ => { });
        await app.StartAsync(ct);
        using var http = app.GetTestClient();

        using var acme = await http.GetAsync(Discovery(Acme), ct);
        using var globex = await http.GetAsync(Discovery(Globex), ct);

        Assert.Equal(HttpStatusCode.OK, acme.StatusCode);
        Assert.Equal(HttpStatusCode.OK, globex.StatusCode);
    }

    // The configuration binder keeps a null in a collection of strings or addresses, while one in a collection of
    // objects, such as the secrets, becomes an empty object.
    [Theory]
    [InlineData("PostLogoutRedirectUris", """{"ClientId":"web","PostLogoutRedirectUris":[null]}""")]
    [InlineData("RedirectUris", """{"ClientId":"web","RedirectUris":[null]}""")]
    [InlineData("AllowedGrantTypes", """{"ClientId":"web","AllowedGrantTypes":[null]}""")]
    public async Task ATenantOfTheSettingsWithANull_RefusesTheStart_NamingTheValue(string member, string client)
    {
        var configuration = new ConfigurationBuilder()
            .AddJsonStream(new MemoryStream(Encoding.UTF8.GetBytes($$"""{"Client":{{client}}}""")))
            .Build();
        var bound = configuration.GetSection("Client").Get<ClientInfo>()!;

        // The settings are read as the endpoints are mapped, so the refusal may come before the start itself
        var refusal = await Assert.ThrowsAsync<OptionsValidationException>(async () =>
        {
            await using var app = Build(_ => { }, options =>
            {
                options.Tenants.Add(Tenant(Acme));
                options.Tenants.Add(Tenant(Globex, bound));
            });
            await app.StartAsync(TestContext.Current.CancellationToken);
        });

        var failure = Assert.Single(refusal.Failures);
        Assert.Contains($"'{Globex}'", failure, StringComparison.Ordinal);
        Assert.Contains($"'{ClientId}'", failure, StringComparison.Ordinal);
        Assert.Contains(member, failure, StringComparison.Ordinal);
    }

    private static string Discovery(string tenantId) => $"{Host}/tenants/{tenantId}/.well-known/openid-configuration";

    private static TenantDefinition FromStoredJson(TenantDefinition tenant, string path, string value)
    {
        var json = JsonSerializer.SerializeToNode(tenant)!;
        var segments = path.Split('/');
        var parent = segments[..^1].Aggregate(json, (node, segment)
            => int.TryParse(segment, out var index) ? node[index]! : node[segment]!);
        parent[segments[^1]] = JsonNode.Parse(value);
        return json.Deserialize<TenantDefinition>()!;
    }

    private static TenantDefinition Tenant(string id, ClientInfo? client = null)
    {
        var scope = new ScopeDefinition("orders", "order_id");
        return new TenantDefinition
        {
            Id = id,
            Issuer = new Uri($"{Host}/tenants/{id}"),
            Clients =
            [
                client ?? new ClientInfo(ClientId)
                {
                    ClientSecrets = [new ClientSecret { Sha512Hash = SHA512.HashData(Encoding.UTF8.GetBytes("secret")) }],
                    TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretPost,
                    AllowedGrantTypes = [GrantTypes.AuthorizationCode],
                    AllowedScopes = [Scopes.OpenId],
                    RedirectUris = [new Uri("https://client.example.com/callback")],
                    PostLogoutRedirectUris = [new Uri("https://client.example.com/")],
                },
            ],
            Scopes = [scope],
            Resources = [new ResourceDefinition(new Uri("https://api.example.com"), scope)],
            SigningKeys = [JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256)],
        };
    }

    private static WebApplication Build(Action<IServiceCollection> services, Action<OidcOptions> configure)
    {
        TestLicense.Loaded.GetAwaiter().GetResult();

        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Services.AddDistributedMemoryCache();
        builder.Services.AddMemoryCache();
        builder.Services.AddConsentGrantedForEveryClient();
        builder.Services.AddOidcServices(configure);
        services(builder.Services);

        var app = builder.Build();
        app.UseMultiTenancy();
        app.UseCors();
        app.MapOidcEndpoints();
        return app;
    }
}
