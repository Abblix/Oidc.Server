// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Tests.Shared;
using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using System.Web;
using Abblix.Jwt;
using Abblix.Oidc.Server.AspNetCore.MultiTenancy;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Features;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Consents;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Features.UserInfo;
using Abblix.Oidc.Server.MinimalApi;
using Abblix.Oidc.Server.Model;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Microsoft.Net.Http.Headers;
using ResponseParameters = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse.Parameters;

namespace Abblix.Oidc.Server.MultiTenancy.E2E.Tests;

public sealed class SingleTenantWithoutTheCallTests
{
    private const string Host = "https://auth.example.com";
    private const string OtherHost = "https://other.example.com";

    // A host's own endpoint answering which tenant its code sees, inside a scope it enters and after it
    private const string TenantPath = "/tenant";
    private const char Separator = '|';

    // Long enough for a request that does not wait for the load to be answered
    private static readonly TimeSpan WhileTheLoadIsHeld = TimeSpan.FromSeconds(2);

    // Long beyond any start, short of a run that hangs
    private static readonly TimeSpan StartBound = TimeSpan.FromSeconds(30);
    private const string ClientId = "single-tenant-client";
    private const string ClientSecret = "single-tenant-secret";
    private const string RedirectUri = "https://client.example.com/callback";
    private const string CodeVerifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    private const string CodeChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    [Fact]
    public async Task OneTenantAtTheRoot_IsServedWithoutTheCall()
    {
        await using var app = await StartAsync([Tenant("acme", Host)]);
        using var http = Client(app);

        using var discovery = await http.GetAsync("/.well-known/openid-configuration", TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.OK, discovery.StatusCode);
        Assert.Equal(Host, (await ReadJsonAsync(discovery))[ConfigurationResponse.Parameters.Issuer]?.GetValue<string>());

        using var token = await RequestTokenAsync(http);
        Assert.Equal(HttpStatusCode.OK, token.StatusCode);
        Assert.Equal(Host, IssuerOf((await ReadJsonAsync(token))[TokenResponse.Parameters.AccessToken]!.GetValue<string>()));
    }

    [Theory]
    [InlineData(StartOrder.Concurrent)]
    [InlineData(StartOrder.ServerAfterTheWebHost)]
    public async Task ARequestDuringTheFirstLoad_WaitsForItAndIsServed(StartOrder order)
    {
        var ct = TestContext.Current.CancellationToken;
        var preparation = new HeldPreparation();
        var arrival = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var host = order switch
        {
            StartOrder.Concurrent => Build([Tenant("acme", Host)], services =>
            {
                services.Configure<HostOptions>(options => options.ServicesStartConcurrently = true);
                services.AddSingleton<ITenantOpening>(preparation);
            }, arrival: arrival),
            StartOrder.ServerAfterTheWebHost => BuildWithTheServerAfterTheWebHost(preparation, arrival),
            _ => throw new ArgumentOutOfRangeException(nameof(order), order, null),
        };

        var start = host.StartAsync(ct);
        await preparation.Entered.Task.WaitAsync(StartBound, ct);
        using var http = host.GetTestClient();
        http.BaseAddress = new Uri(Host);
        var discovery = http.GetAsync("/.well-known/openid-configuration", ct);

        // The request is inside the server while the load is held open, and a server that did not wait for the load
        // answers it within the bound
        await arrival.Task.WaitAsync(StartBound, ct);
        await Task.WhenAny(discovery, Task.Delay(WhileTheLoadIsHeld, ct));
        Assert.False(discovery.IsCompleted);

        preparation.Release.SetResult();
        await start;

        using var response = await discovery;
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        await host.StopAsync(ct);
    }

    public enum StartOrder
    {
        Concurrent,

        // The web host starts first and takes requests before the tenants are loaded.
        ServerAfterTheWebHost,
    }

    // A root issuer does not cover a path base the host set, while a request at the root is still served.
    [Fact]
    public async Task ARequestUnderAPathBase_IsNotServedAsTheTenant()
    {
        await using var app = await StartAsync([Tenant("acme", Host)], pathBase: "/x");
        using var http = Client(app);

        using var underPathBase = await http.GetAsync("/x/.well-known/openid-configuration", TestContext.Current.CancellationToken);
        using var atTheRoot = await http.GetAsync("/.well-known/openid-configuration", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.NotFound, underPathBase.StatusCode);
        Assert.Equal(HttpStatusCode.OK, atTheRoot.StatusCode);
    }

    // Without the call nothing compares the request's host name with the issuer's.
    [Fact]
    public async Task ARequestOnAnotherHost_IsServedAsTheOneTenant()
    {
        await using var app = await StartAsync([Tenant("acme", Host)]);
        using var http = app.GetTestClient();
        http.BaseAddress = new Uri(OtherHost);

        using var response = await http.GetAsync("/.well-known/openid-configuration", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(Host, (await ReadJsonAsync(response))[ConfigurationResponse.Parameters.Issuer]?.GetValue<string>());
    }

    // The published address, which the JWT bearer grant and client authentication accept, is the issuer's, never the
    // name the document was fetched by.
    [Fact]
    public async Task ADocumentFetchedByAnInternalName_PublishesEveryEndpointOnTheIssuersAuthority()
    {
        await using var app = await StartAsync([Tenant("acme", Host)]);
        using var http = app.GetTestClient();
        http.BaseAddress = new Uri(InternalName);

        using var response = await http.GetAsync("/.well-known/openid-configuration", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var document = await ReadJsonAsync(response);
        Assert.All(PublishedEndpoints, member =>
        {
            var published = document[member]?.GetValue<string>();
            Assert.NotNull(published);
            Assert.StartsWith(Host + "/", published, StringComparison.Ordinal);
        });
    }

    // The client reads, updates and deletes its registration at that address (RFC 7592 sections 2.1 to 2.3).
    [Theory]
    [InlineData(false, InternalName, "")]
    [InlineData(true, "https://auth.example.com:8443", "")]
    [InlineData(true, "https://AUTH.EXAMPLE.COM:8443", "")]
    [InlineData(true, "https://auth.example.com:8443", "/tenants/acme")]
    public async Task TheConfigurationEndpointHandedBack_IsOnTheIssuersAuthorityAndServed(
        bool callsMultiTenancy, string reachedBy, string tenantPath)
    {
        var ct = TestContext.Current.CancellationToken;
        var issuer = Host + tenantPath;
        await using var app = await StartAsync(
            [Tenant("acme", issuer)],
            callsMultiTenancy: callsMultiTenancy,
            services: services =>
            {
                services.AddDynamicClientRegistration();
                services.Configure<OidcOptions>(options => options.RequireInitialAccessToken = false);
                EveryConsentGiven.Register(services);
            });
        using var http = app.GetTestClient();
        http.BaseAddress = new Uri(reachedBy);

        using var discovery = await http.GetAsync(tenantPath + "/.well-known/openid-configuration", ct);
        Assert.Equal(HttpStatusCode.OK, discovery.StatusCode);
        var registrationEndpoint = new Uri(
            (await ReadJsonAsync(discovery))[ConfigurationResponse.Parameters.RegistrationEndpoint]!.GetValue<string>());

        using var registered = await http.PostAsync(
            registrationEndpoint.AbsolutePath,
            JsonContent.Create(new JsonObject
            {
                [ClientRegistrationRequest.Parameters.RedirectUris] = new JsonArray(RedirectUri),
            }),
            ct);
        var registration = await ReadJsonAsync(registered);
        Assert.True(registered.IsSuccessStatusCode, registration.ToJsonString());
        var configurationEndpoint = new Uri(
            registration[ClientRegistrationResponse.Parameters.RegistrationClientUri]!.GetValue<string>());
        var accessToken = registration[ClientRegistrationResponse.Parameters.RegistrationAccessToken]!.GetValue<string>();
        var clientId = registration[ClientRegistrationResponse.Parameters.ClientId]!.GetValue<string>();
        Assert.StartsWith(issuer + "/", configurationEndpoint.OriginalString, StringComparison.Ordinal);
        Assert.Equal(issuer, IssuerOf(accessToken));
        // Addressed to the tenant it manages the client at, so it is honored at the address handed back
        Assert.Equal(issuer, PayloadOf(accessToken)[IanaClaimTypes.Aud]?.GetValue<string>());

        using var read = await SendAsync(http, HttpMethod.Get, configurationEndpoint, accessToken);
        var readBody = await ReadJsonAsync(read);
        Assert.True(read.StatusCode == HttpStatusCode.OK, readBody.ToJsonString());
        Assert.Equal(clientId, readBody[ClientRegistrationResponse.Parameters.ClientId]?.GetValue<string>());
        Assert.Equal(
            configurationEndpoint.OriginalString,
            readBody[ClientRegistrationResponse.Parameters.RegistrationClientUri]?.GetValue<string>());

        using var updated = await SendAsync(
            http,
            HttpMethod.Put,
            configurationEndpoint,
            accessToken,
            new JsonObject
            {
                [ClientRegistrationResponse.Parameters.ClientId] = clientId,
                [ClientRegistrationRequest.Parameters.RedirectUris] = new JsonArray(RedirectUri),
                [ClientRegistrationRequest.Parameters.ClientName] = "renamed",
            });
        var updatedBody = await ReadJsonAsync(updated);
        Assert.True(updated.StatusCode == HttpStatusCode.OK, updatedBody.ToJsonString());
        Assert.Equal(
            configurationEndpoint.OriginalString,
            updatedBody[ClientRegistrationResponse.Parameters.RegistrationClientUri]?.GetValue<string>());
        // RFC 7592 section 2.2 lets the server issue a new registration access token with the update
        var currentToken =
            updatedBody[ClientRegistrationResponse.Parameters.RegistrationAccessToken]?.GetValue<string>() ?? accessToken;

        using var deleted = await SendAsync(http, HttpMethod.Delete, configurationEndpoint, currentToken);
        Assert.Equal(HttpStatusCode.NoContent, deleted.StatusCode);

        using var readAgain = await SendAsync(http, HttpMethod.Get, configurationEndpoint, currentToken);
        Assert.NotEqual(HttpStatusCode.OK, readAgain.StatusCode);
    }

    // Minimal API discovery takes each endpoint's path from the IOidcEndpointResolver the host registers.
    [Fact]
    public async Task DiscoveryPublishesThePathTheHostsEndpointResolverAnswers()
    {
        await using var app = await StartAsync(
            [Tenant("acme", Host)],
            services: services => services.Replace(
                ServiceDescriptor.Scoped<IOidcEndpointResolver>(_ => new TokenEndpointElsewhere())));
        using var http = Client(app);

        using var response = await http.GetAsync("/.well-known/openid-configuration", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(
            Host + TokenEndpointElsewhere.Path,
            (await ReadJsonAsync(response))[ConfigurationResponse.Parameters.TokenEndpoint]?.GetValue<string>());
    }

    // Answers a foreign host, which discovery must not publish, and a path no route is mapped at.
    private sealed class TokenEndpointElsewhere : IOidcEndpointResolver
    {
        public const string Path = "/elsewhere/token";

        public Uri? Resolve(OidcEndpoints endpoint)
            => endpoint == OidcEndpoints.Token ? new Uri("https://resolver.example.com" + Path) : null;
    }

    private static async Task<HttpResponseMessage> SendAsync(
        HttpClient http, HttpMethod method, Uri address, string accessToken, JsonObject? body = null)
    {
        using var request = new HttpRequestMessage(method, address);
        request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue(TokenTypes.Bearer, accessToken);
        if (body is not null)
            request.Content = JsonContent.Create(body);
        return await http.SendAsync(request, TestContext.Current.CancellationToken);
    }

    // A name the host is reached by inside its own network, which no client outside it can resolve
    private const string InternalName = "https://oidc-svc:8080";

    // The endpoints a host enabling the base set publishes in its discovery document
    private static readonly string[] PublishedEndpoints =
    [
        ConfigurationResponse.Parameters.JwksUri,
        ConfigurationResponse.Parameters.AuthorizationEndpoint,
        ConfigurationResponse.Parameters.TokenEndpoint,
        ConfigurationResponse.Parameters.UserInfoEndpoint,
        ConfigurationResponse.Parameters.EndSessionEndpoint,
        ConfigurationResponse.Parameters.PushedAuthorizationRequestEndpoint,
    ];

    // A scope the host enters wins over the one tenant: the work it wraps addresses another tenant on purpose.
    [Fact]
    public async Task AScopeTheHostEnters_TakesPrecedenceOverTheOneTenant()
    {
        var globex = Tenant("globex", Host + "/tenants/globex");
        await using var app = await StartAsync(
            [Tenant("acme", Host)],
            hostEndpoints: endpoints => endpoints.MapGet(TenantPath, (ITenantAccessor accessor) =>
            {
                string? inScope;
                using (TenantScope.Enter(globex))
                {
                    inScope = accessor.Current?.Tenant.Id;
                }

                return Results.Text($"{inScope}{Separator}{accessor.Current?.Tenant.Id}");
            }));
        using var http = Client(app);

        var seen = await http.GetStringAsync(TenantPath, TestContext.Current.CancellationToken);

        Assert.Equal($"globex{Separator}acme", seen);
    }

    [Fact]
    public async Task WithTheCall_ARequestOnAnotherHost_ReachesNoTenant()
    {
        await using var app = await StartAsync([Tenant("acme", Host)], callsMultiTenancy: true);
        using var http = app.GetTestClient();
        http.BaseAddress = new Uri(OtherHost);

        using var response = await http.GetAsync("/.well-known/openid-configuration", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    [Fact]
    public async Task WithTheCall_AReaderBeforeIt_DoesNotSettleTheTenant()
    {
        await using var app = await StartAsync([Tenant("acme", Host)], callsMultiTenancy: true, readsTenantFirst: true);
        using var http = app.GetTestClient();
        http.BaseAddress = new Uri(OtherHost);

        using var response = await http.GetAsync("/.well-known/openid-configuration", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    [Fact]
    public async Task AReaderBeforeThePathBase_DoesNotSettleTheTenant()
    {
        await using var app = await StartAsync([Tenant("acme", Host)], pathBase: "/x", readsTenantFirst: true);
        using var http = Client(app);

        using var response = await http.GetAsync("/x/.well-known/openid-configuration", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    [Fact]
    public async Task TheAuthorizationCodeFlow_RunsWithoutTheCall()
    {
        var ct = TestContext.Current.CancellationToken;
        await TestLicense.Loaded;
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Services.AddDistributedMemoryCache();
        builder.Services.AddMemoryCache();
        builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme).AddCookie();
        builder.Services.AddAuthorization();
        builder.Services.AddSingleton<IUserInfoProvider, SignedInUserInfo>();
        builder.Services.AddSingleton<IUserConsentsProvider, EverythingConsented>();
        builder.Services.AddOidcServices(options =>
        {
            options.EnabledEndpoints = OidcEndpoints.Base;
            options.Tenants.Add(Tenant("acme", Host));
        });
        await using var app = builder.Build();
        app.UseRouting();
        app.UseCors();
        app.UseAuthentication();
        app.UseAuthorization();
        app.MapGet("/login", async (IAuthSessionService sessions, TimeProvider clock) =>
        {
            await sessions.SignInAsync(new AuthSession("alice", "session-1", clock.GetUtcNow(), "local"));
            return Results.Ok();
        });
        app.MapOidcEndpoints();
        await app.StartAsync(ct);
        using var http = Client(app);

        using var login = await http.GetAsync("/login", ct);
        var cookie = string.Join("; ", login.Headers.GetValues("Set-Cookie").Select(header => header.Split(';')[0]));

        var query = HttpUtility.ParseQueryString(string.Empty);
        query[AuthorizationRequest.Parameters.ClientId] = ClientId;
        query[AuthorizationRequest.Parameters.ResponseType] = ResponseTypes.Code;
        query[AuthorizationRequest.Parameters.RedirectUri] = RedirectUri;
        query[AuthorizationRequest.Parameters.Scope] = Scopes.OpenId;
        query[AuthorizationRequest.Parameters.Nonce] = "nonce";
        query[AuthorizationRequest.Parameters.CodeChallenge] = CodeChallenge;
        query[AuthorizationRequest.Parameters.CodeChallengeMethod] = CodeChallengeMethods.S256;
        using var authorize = new HttpRequestMessage(HttpMethod.Get, $"/connect/authorize?{query}");
        authorize.Headers.Add(HeaderNames.Cookie, cookie);
        using var authorized = await http.SendAsync(authorize, ct);
        Assert.Equal(HttpStatusCode.SeeOther, authorized.StatusCode);
        var code = HttpUtility.ParseQueryString(authorized.Headers.Location!.Query)[ResponseParameters.Code];
        Assert.False(string.IsNullOrEmpty(code));

        using var token = await http.PostAsync(
            "/connect/token",
            new FormUrlEncodedContent(new Dictionary<string, string>
            {
                [TokenRequest.Parameters.GrantType] = GrantTypes.AuthorizationCode,
                [TokenRequest.Parameters.Code] = code,
                [TokenRequest.Parameters.RedirectUri] = RedirectUri,
                [TokenRequest.Parameters.CodeVerifier] = CodeVerifier,
                [ClientRequest.Parameters.ClientId] = ClientId,
                [ClientRequest.Parameters.ClientSecret] = ClientSecret,
            }),
            ct);

        Assert.Equal(HttpStatusCode.OK, token.StatusCode);
        Assert.Equal(Host, IssuerOf((await ReadJsonAsync(token))[TokenResponse.Parameters.IdToken]!.GetValue<string>()));
    }

    // The license names one host, so no row has several tenants at the roots of hosts of their own.
    [Theory]
    [InlineData("path")]
    [InlineData("several")]
    [InlineData("store")]
    [InlineData("catalog")]
    public async Task AHostNeedingTheCall_DoesNotStartWithoutIt(string why)
    {
        TenantDefinition[] tenants = why switch
        {
            "path" => [Tenant("acme", Host + "/tenants/acme")],
            "several" => [Tenant("acme", Host + "/tenants/acme"), Tenant("globex", Host + "/tenants/globex")],
            "store" or "catalog" => [Tenant("acme", Host)],
            _ => throw new ArgumentOutOfRangeException(nameof(why), why, null),
        };
        Action<IServiceCollection>? ownTenants = why switch
        {
            "store" => services => services.AddSingleton<ITenantStore, OwnStore>(),
            "catalog" => services => services.AddSingleton<ITenantCatalog>(
                provider => new OwnCatalog(provider.GetRequiredService<StoreTenantCatalog>())),
            _ => null,
        };
        var app = Build(tenants, ownTenants);

        var refusal = await Assert.ThrowsAsync<InvalidOperationException>(
            () => app.StartAsync(TestContext.Current.CancellationToken));

        Assert.Contains(nameof(MultiTenancyExtensions.UseMultiTenancy), refusal.Message, StringComparison.Ordinal);
        await app.DisposeAsync();
    }

    // A writer beside the tenants of the options would write where the server never reads.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AWriterBesideTheTenantsOfTheOptions_DoesNotStart(bool callsMultiTenancy)
    {
        var app = Build(
            [Tenant("acme", Host)],
            services => services.AddSingleton<ITenantStoreWriter>(new MemoryTenantStore()),
            callsMultiTenancy: callsMultiTenancy);

        var refusal = await Assert.ThrowsAsync<OptionsValidationException>(
            () => app.StartAsync(TestContext.Current.CancellationToken));

        Assert.Contains(nameof(ITenantStoreWriter), refusal.Message, StringComparison.Ordinal);
        await app.DisposeAsync();
    }

    // Without the call the server changes no tenant while it runs.
    [Fact]
    public async Task CreatingATenantWithoutTheCall_IsRefusedNamingIt()
    {
        await using var app = await StartAsync([Tenant("acme", Host)]);
        var manager = app.Services.GetRequiredService<ITenantManager>();

        var refusal = await Assert.ThrowsAsync<InvalidOperationException>(
            () => manager.CreateAsync(Tenant("globex", Host + "/tenants/globex"), TestContext.Current.CancellationToken));

        Assert.Contains(nameof(MultiTenancyExtensions.UseMultiTenancy), refusal.Message, StringComparison.Ordinal);
    }

    private static async Task<WebApplication> StartAsync(
        TenantDefinition[] tenants,
        string? pathBase = null,
        bool callsMultiTenancy = false,
        bool readsTenantFirst = false,
        Action<WebApplication>? hostEndpoints = null,
        Action<IServiceCollection>? services = null)
    {
        var app = Build(
            tenants,
            ownTenants: services,
            pathBase: pathBase,
            callsMultiTenancy: callsMultiTenancy,
            readsTenantFirst: readsTenantFirst,
            hostEndpoints: hostEndpoints);
        await app.StartAsync(TestContext.Current.CancellationToken);
        return app;
    }

    private static WebApplication Build(
        TenantDefinition[] tenants,
        Action<IServiceCollection>? ownTenants = null,
        string? pathBase = null,
        bool callsMultiTenancy = false,
        bool readsTenantFirst = false,
        TaskCompletionSource? arrival = null,
        Action<WebApplication>? hostEndpoints = null)
    {
        TestLicense.Loaded.GetAwaiter().GetResult();

        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Services.AddDistributedMemoryCache();
        builder.Services.AddMemoryCache();
        builder.Services.AddConsentGrantedForEveryClient();
        builder.Services.AddOidcServices(options =>
        {
            options.EnabledEndpoints = OidcEndpoints.Base;
            foreach (var tenant in tenants)
                options.Tenants.Add(tenant);
        });

        ownTenants?.Invoke(builder.Services);

        var app = builder.Build();

        if (arrival is not null)
        {
            app.Use(async (context, next) =>
            {
                arrival.TrySetResult();
                await next(context);
            });
        }

        // A host's own middleware reading the tenant before anything has resolved the request, as a logging one may
        if (readsTenantFirst)
        {
            app.Use(async (context, next) =>
            {
                _ = context.RequestServices.GetRequiredService<ITenantAccessor>().Current;
                await next(context);
            });
        }

        if (pathBase is not null)
            app.UsePathBase(pathBase);

        if (callsMultiTenancy)
            app.UseMultiTenancy();
        else
            app.UseRouting();

        app.UseCors();
        app.MapOidcEndpoints();
        hostEndpoints?.Invoke(app);
        return app;
    }

    private static IHost BuildWithTheServerAfterTheWebHost(HeldPreparation preparation, TaskCompletionSource arrival)
    {
        TestLicense.Loaded.GetAwaiter().GetResult();

        return new HostBuilder()
            .ConfigureWebHost(web => web
                .UseTestServer()
                .Configure(app =>
                {
                    app.Use(async (context, next) =>
                    {
                        arrival.TrySetResult();
                        await next(context);
                    });
                    app.UseRouting();
                    app.UseCors();
                    app.UseEndpoints(endpoints => endpoints.MapOidcEndpoints());
                }))
            .ConfigureServices(services =>
            {
                services.AddRouting();
                services.AddDistributedMemoryCache();
                services.AddMemoryCache();
                services.AddConsentGrantedForEveryClient();
                services.AddOidcServices(options =>
                {
                    options.EnabledEndpoints = OidcEndpoints.Base;
                    options.Tenants.Add(Tenant("acme", Host));
                });
                services.AddSingleton<ITenantOpening>(preparation);
            })
            .Build();
    }

    private static TenantDefinition Tenant(string id, string issuer) => new()
    {
        Id = id,
        Issuer = new Uri(issuer),
        ClientSecretEncryption = new ClientSecretEncryptionSettings
        {
            Key = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)),
        },
        LoginUri = new Uri("/login", UriKind.Relative),
        Clients =
        [
            new ClientInfo(ClientId)
            {
                ClientSecrets =
                [
                    new ClientSecret { Sha512Hash = SHA512.HashData(Encoding.UTF8.GetBytes(ClientSecret)) },
                ],
                TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretPost,
                AllowedGrantTypes = [GrantTypes.ClientCredentials, GrantTypes.AuthorizationCode],
                RedirectUris = [new Uri(RedirectUri)],
                PkceRequired = true,
            },
        ],
        SigningKeys = [JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature)],
    };

    private sealed class HeldPreparation : ITenantOpening
    {
        public TaskCompletionSource Entered { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public TaskCompletionSource Release { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public async Task<IReadOnlyDictionary<string, Exception>> OpenAsync(
            IReadOnlyCollection<TenantDefinition> tenants,
            CancellationToken cancellationToken)
        {
            Entered.TrySetResult();
            await Release.Task;
            return new Dictionary<string, Exception>();
        }
    }

    private sealed class OwnStore(IOptions<OidcOptions> options) : ITenantStore
    {
        private readonly OptionsTenantStore _declared = new(options);

        public Task<IReadOnlyCollection<StoredTenant>> ListAsync(CancellationToken cancellationToken)
            => _declared.ListAsync(cancellationToken);
    }

    private sealed class OwnCatalog(StoreTenantCatalog served) : ITenantCatalog
    {
        public ValueTask<TenantDefinition?> FindByIdAsync(string tenantId, CancellationToken cancellationToken)
            => served.FindByIdAsync(tenantId, cancellationToken);

        public ValueTask<TenantDefinition?> FindByAddressAsync(string host, string path, CancellationToken cancellationToken)
            => served.FindByAddressAsync(host, path, cancellationToken);
    }

    private static HttpClient Client(WebApplication app)
    {
        var http = app.GetTestClient();
        http.BaseAddress = new Uri(Host);
        return http;
    }

    private static Task<HttpResponseMessage> RequestTokenAsync(HttpClient http)
        => http.PostAsync(
            "/connect/token",
            new FormUrlEncodedContent(new Dictionary<string, string>
            {
                [TokenRequest.Parameters.GrantType] = GrantTypes.ClientCredentials,
                [ClientRequest.Parameters.ClientId] = ClientId,
                [ClientRequest.Parameters.ClientSecret] = ClientSecret,
            }),
            TestContext.Current.CancellationToken);

    private static async Task<JsonNode> ReadJsonAsync(HttpResponseMessage response)
        => JsonNode.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))!;

    private static string? IssuerOf(string jwt) => PayloadOf(jwt)[IanaClaimTypes.Iss]?.GetValue<string>();

    private static JsonNode PayloadOf(string jwt)
    {
        var payload = jwt.Split('.')[1];
        payload += new string('=', (4 - payload.Length % 4) % 4);
        var json = Encoding.UTF8.GetString(Convert.FromBase64String(payload.Replace('-', '+').Replace('_', '/')));
        return JsonNode.Parse(json)!;
    }
}
