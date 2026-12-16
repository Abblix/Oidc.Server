// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using Abblix.Oidc.Server.AspNetCore.MultiTenancy;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features;
using Abblix.Oidc.Server.Features.ClientAuthentication;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Consents;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.MinimalApi;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.Common;
using Abblix.Utils;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;

namespace Abblix.Oidc.Server.MultiTenancy.E2E.Tests;

// RFC 9701 section 5 answers 400 to a caller that does not authenticate, and a host's own authenticators count.
public sealed class IntrospectionHostAuthenticatorTests : IAsyncLifetime
{
    private const string Host = "https://auth.example.com";
    private const string Acme = "/tenants/acme";
    private const string ClientId = "resource-server";

    // No authenticator of the library reads this header.
    private const string ApiKeyHeader = "X-Resource-Server-Key";

    private const string ApiKey = "resource-server-key";

    private sealed class ApiKeyAuthenticator(IHttpContextAccessor httpContextAccessor) : IClientAuthenticator
    {
        public IEnumerable<string> ClientAuthenticationMethodsSupported => [];

        public Task<IEnumerable<string>> FindPresentedCredentialsAsync(
            TenantDefinition tenant,
            ClientRequest request,
            IClientInfoProvider clients)
            => Task.FromResult<IEnumerable<string>>(PresentedKey() is null ? [] : [ApiKeyHeader]);

        public Task<Result<ClientInfo, OidcError>> TryAuthenticateClientAsync(
            TenantDefinition tenant,
            ClientRequest request,
            IClientInfoProvider clients)
            => Task.FromResult(Authenticate(tenant));

        private string? PresentedKey()
            => httpContextAccessor.HttpContext!.Request.Headers.TryGetValue(ApiKeyHeader, out var presented)
                ? presented.ToString()
                : null;

        private Result<ClientInfo, OidcError> Authenticate(TenantDefinition tenant)
        {
            if (PresentedKey() is not { } presented)
                return ClientAuthenticationFailures.NoCredential;

            if (presented != ApiKey)
                return ClientAuthenticationFailures.InvalidCredential;

            return tenant.Clients.First(client => client.ClientId == ClientId);
        }
    }

    private WebApplication? _app;
    private HttpClient? _http;

    public async ValueTask InitializeAsync()
    {
        await TestLicense.Loaded;

        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Services.AddDistributedMemoryCache();
        builder.Services.AddMemoryCache();
        builder.Services.AddAuthentication().AddCookie();
        builder.Services.AddAuthorization();
        builder.Services.AddHttpContextAccessor();
        builder.Services.AddSingleton<IClientAuthenticator, ApiKeyAuthenticator>();
        builder.Services.AddIntrospection();
        builder.Services.AddConsentGrantedForEveryClient();
        builder.Services.AddOidcServices(options =>
            options.EnabledEndpoints = OidcEndpoints.Base | OidcEndpoints.Introspection);
        builder.Services.Configure<OidcOptions>(options => options.Tenants.Add(new TenantDefinition
        {
            Id = "acme",
            Issuer = new Uri(Host + Acme),
            SigningKeys = [Abblix.Jwt.JsonWebKeyFactory.CreateRsa(Abblix.Jwt.PublicKeyUsages.Signature)],
            Clients =
            [
                new ClientInfo(ClientId)
                {
                    // A secret of its own as well, which these requests never present
                    ClientSecrets =
                    [
                        new ClientSecret
                        {
                            Sha512Hash = System.Security.Cryptography.SHA512.HashData("unused"u8.ToArray()),
                        },
                    ],
                    TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretPost,
                    AllowedGrantTypes = [GrantTypes.ClientCredentials],
                },
            ],
        }));

        _app = builder.Build();
        _app.UseMultiTenancy();
        _app.UseCors();
        _app.MapOidcEndpoints();
        await _app.StartAsync(TestContext.Current.CancellationToken);

        _http = _app.GetTestClient();
        _http.BaseAddress = new Uri(Host);
    }

    public async ValueTask DisposeAsync()
    {
        _http?.Dispose();
        if (_app is not null)
            await _app.DisposeAsync();
    }

    private async Task<HttpResponseMessage> IntrospectAsync(string? apiKey, string? clientSecret = null)
    {
        var form = new Dictionary<string, string>
        {
            [IntrospectionRequest.Parameters.Token] = "any-token",
            [ClientRequest.Parameters.ClientId] = ClientId,
        };
        if (clientSecret is not null)
            form[ClientRequest.Parameters.ClientSecret] = clientSecret;

        using var request = new HttpRequestMessage(HttpMethod.Post, Acme + "/connect/introspect")
        {
            Content = new FormUrlEncodedContent(form),
        };
        if (apiKey is not null)
            request.Headers.Add(ApiKeyHeader, apiKey);

        return await _http!.SendAsync(request, TestContext.Current.CancellationToken);
    }

    [Fact]
    public async Task ACallerTheHostsAuthenticatorProves_IsServed()
    {
        Assert.Equal(HttpStatusCode.OK, (await IntrospectAsync(ApiKey)).StatusCode);
    }

    // A key presented and refused is 401 (RFC 7662 section 2.3), not the 400 of RFC 9701 section 5 for presenting none.
    [Fact]
    public async Task AWrongKeyInTheHostsHeader_Is401()
    {
        Assert.Equal(HttpStatusCode.Unauthorized, (await IntrospectAsync("not-the-key")).StatusCode);
    }

    // The host's method counts, so its key beside a body secret is two methods (RFC 6749 sections 2.3 and 5.2).
    [Fact]
    public async Task TheHostsKeyBesideABodySecret_IsAnInvalidRequest()
    {
        var response = await IntrospectAsync(ApiKey, clientSecret: "unused");

        var raw = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.True(response.StatusCode == HttpStatusCode.BadRequest, $"{(int)response.StatusCode}: {raw}");
        Assert.Equal(
            ErrorCodes.InvalidRequest,
            System.Text.Json.Nodes.JsonNode.Parse(raw)![ErrorResponse.Parameters.Error]!.GetValue<string>());
    }

    [Fact]
    public async Task ARequestNoAuthenticatorFindsACredentialIn_Is400()
    {
        Assert.Equal(HttpStatusCode.BadRequest, (await IntrospectAsync(apiKey: null)).StatusCode);
    }
}
