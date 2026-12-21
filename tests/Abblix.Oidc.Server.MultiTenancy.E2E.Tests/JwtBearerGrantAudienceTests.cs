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
using System.Text.Json.Nodes;
using Abblix.Jwt;
using Abblix.Oidc.Server.AspNetCore.MultiTenancy;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Consents;
using Abblix.Oidc.Server.Features.JwtBearer;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.MinimalApi;
using Abblix.Oidc.Server.Model;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace Abblix.Oidc.Server.MultiTenancy.E2E.Tests;

// RFC 10070 section 4 case A admits the issuer or the token endpoint URL. That URL is on the issuer's authority, never
// the request's host, or an assertion minted for another service on the same host would match.
public sealed class JwtBearerGrantAudienceTests
{
    private const string Host = "https://auth.example.com";
    private const string Acme = "/tenants/acme";
    private const string TokenPath = "/connect/token";
    private const string ClientId = "bearer-client";
    private const string ClientSecret = "bearer-client-secret";
    private const string AssertionIssuer = "https://idp.example.com";

    private const string AnotherPort = "auth.example.com:8443";
    private const string AnotherCase = "AUTH.example.com";
    private const string MtlsBase = "https://mtls.example.com";
    private const string MtlsHostWithAnotherPort = "mtls.example.com:8443";

    private static readonly RsaJsonWebKey AssertionKey = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature);

    // Control: the same request naming the issuer's token endpoint, or the issuer, is issued a token.
    [Theory]
    [InlineData(AnotherPort, true)]
    [InlineData(AnotherPort, false)]
    [InlineData(AnotherCase, true)]
    [InlineData(AnotherCase, false)]
    public async Task TheTokenEndpointAsTheRequestSpellsIt_IsNotThisServer(string requestHost, bool strict)
    {
        await using var app = await StartAsync(strict);

        using var refused = await GrantAsync(app, requestHost, $"https://{requestHost}{Acme}{TokenPath}");
        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(ErrorCodes.InvalidGrant, await ErrorResponseReader.ErrorCodeOf(refused));

        using var onTheIssuersAuthority = await GrantAsync(app, requestHost, Host + Acme + TokenPath);
        Assert.Equal(HttpStatusCode.OK, onTheIssuersAuthority.StatusCode);

        using var theIssuer = await GrantAsync(app, requestHost, Host + Acme);
        Assert.Equal(HttpStatusCode.OK, theIssuer.StatusCode);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task TheApplicationUriAsTheRequestSpellsIt_IsNotThisServer(bool strict)
    {
        await using var app = await StartAsync(strict);

        using var refused = await GrantAsync(app, AnotherPort, $"https://{AnotherPort}{Acme}");

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(ErrorCodes.InvalidGrant, await ErrorResponseReader.ErrorCodeOf(refused));
    }

    // A client following the discovery document and RFC 10070 section 4 case A must not be refused.
    [Fact]
    public async Task TheTokenEndpointDiscoveryPublishes_IsAcceptedWhateverHostTheDocumentWasFetchedOn()
    {
        await using var app = await StartAsync(strict: true);
        using var http = app.GetTestClient();
        http.BaseAddress = new Uri(Host);
        using var discoveryRequest = new HttpRequestMessage(HttpMethod.Get, Acme + "/.well-known/openid-configuration");
        discoveryRequest.Headers.Host = AnotherPort;

        using var discovery = await http.SendAsync(discoveryRequest, TestContext.Current.CancellationToken);
        discovery.EnsureSuccessStatusCode();
        var document = JsonNode.Parse(await discovery.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))!;
        var tokenEndpoint = document[ConfigurationResponse.Parameters.TokenEndpoint]!.GetValue<string>();
        Assert.Equal(Host + Acme + TokenPath, tokenEndpoint);

        using var granted = await GrantAsync(app, AnotherPort, tokenEndpoint);
        Assert.Equal(HttpStatusCode.OK, granted.StatusCode);
    }

    // RFC 8705 section 5 has a mutual-TLS client use the mtls alias, so it may name that alias as the token endpoint.
    [Theory]
    [InlineData(MtlsBase + Acme + TokenPath, HttpStatusCode.OK)]
    [InlineData("https://" + MtlsHostWithAnotherPort + Acme + TokenPath, HttpStatusCode.BadRequest)]
    public async Task TheMutualTlsAlias_IsTheTokenEndpointOnItsOwnAuthority(string audience, HttpStatusCode expected)
    {
        await using var app = await StartAsync(strict: true, mtlsBaseUri: new Uri(MtlsBase));

        using var response = await GrantAsync(app, MtlsHostWithAnotherPort, audience);

        Assert.Equal(expected, response.StatusCode);
    }

    // The scope is judged before the assertion is recorded as used, so the refusal does not spend the retry.
    [Fact]
    public async Task AnAssertionRefusedAScope_IsGrantedWithoutIt()
    {
        await using var app = await StartAsync(strict: true);
        var assertion = await IssueAssertionAsync(app, Host + Acme + TokenPath);

        using var refused = await PostGrantAsync(app, "auth.example.com", assertion, "not-declared");
        var body = JsonNode.Parse(await refused.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))!;
        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(ErrorCodes.InvalidScope, body[ErrorResponse.Parameters.Error]?.GetValue<string>());

        using var granted = await PostGrantAsync(app, "auth.example.com", assertion, scope: null);
        Assert.Equal(HttpStatusCode.OK, granted.StatusCode);
    }

    private static async Task<WebApplication> StartAsync(bool strict, Uri? mtlsBaseUri = null)
    {
        await TestLicense.Loaded;

        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Services.AddDistributedMemoryCache();
        builder.Services.AddMemoryCache();
        builder.Services.AddConsentGrantedForEveryClient();
        builder.Services.AddSingleton<IJwtBearerIssuerProvider, InlineKeyIssuerProvider>();
        builder.Services.AddOidcServices(options =>
        {
            options.EnabledEndpoints = OidcEndpoints.Base;
            // The obsolete setting is set to show that neither value changes what is accepted
#pragma warning disable CS0618
            options.JwtBearer = new JwtBearerOptions
            {
                StrictAudienceValidation = strict,
                TrustedIssuers = [new TrustedIssuer { Issuer = AssertionIssuer, JwksUri = new Uri(AssertionIssuer + "/jwks") }],
            };
#pragma warning restore CS0618
            options.Tenants.Add(new TenantDefinition
            {
                Id = "acme",
                Issuer = new Uri(Host + Acme),
                MtlsBaseUri = mtlsBaseUri,
                SigningKeys = [JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature)],
                Clients =
                [
                    new ClientInfo(ClientId)
                    {
                        ClientSecrets =
                        [
                            new ClientSecret { Sha512Hash = SHA512.HashData(Encoding.UTF8.GetBytes(ClientSecret)) },
                        ],
                        TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretPost,
                        AllowedGrantTypes = [GrantTypes.JwtBearer],
                    },
                ],
            });
        });

        var app = builder.Build();
        app.UseMultiTenancy();
        app.UseCors();
        app.MapOidcEndpoints();
        await app.StartAsync(TestContext.Current.CancellationToken);
        return app;
    }

    private static async Task<HttpResponseMessage> GrantAsync(WebApplication app, string requestHost, string audience)
        => await PostGrantAsync(app, requestHost, await IssueAssertionAsync(app, audience), scope: null);

    private static async Task<string> IssueAssertionAsync(WebApplication app, string audience)
    {
        var now = TimeProvider.System.GetUtcNow();
        return await app.Services.GetRequiredService<IJsonWebTokenCreator>().IssueAsync(
            new JsonWebToken
            {
                Header = { Algorithm = SigningAlgorithms.RS256, KeyId = AssertionKey.KeyId },
                Payload =
                {
                    Issuer = AssertionIssuer,
                    Subject = "user-1",
                    Audiences = [audience],
                    JwtId = Guid.NewGuid().ToString("N"),
                    IssuedAt = now,
                    ExpiresAt = now.AddMinutes(5),
                },
            },
            AssertionKey);
    }

    private static async Task<HttpResponseMessage> PostGrantAsync(
        WebApplication app, string requestHost, string assertion, string? scope)
    {
        var form = new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.JwtBearer,
            [TokenRequest.Parameters.Assertion] = assertion,
            [ClientRequest.Parameters.ClientId] = ClientId,
            [ClientRequest.Parameters.ClientSecret] = ClientSecret,
        };
        if (scope is not null)
            form[TokenRequest.Parameters.Scope] = scope;

        using var http = app.GetTestClient();
        http.BaseAddress = new Uri(Host);
        using var request = new HttpRequestMessage(HttpMethod.Post, Acme + TokenPath)
        {
            Content = new FormUrlEncodedContent(form),
        };
        request.Headers.Host = requestHost;
        return await http.SendAsync(request, TestContext.Current.CancellationToken);
    }

    // Holds the assertion key in memory in place of the issuer's JWKS URI.
    private sealed class InlineKeyIssuerProvider(IOptionsMonitor<OidcOptions> options) : IJwtBearerIssuerProvider
    {
        public JwtBearerOptions Options => options.CurrentValue.JwtBearer;

        public Task<bool> IsTrustedIssuerAsync(TenantDefinition tenant, string issuer)
            => Task.FromResult(issuer == AssertionIssuer);

        public Task<TrustedIssuer?> GetTrustedIssuerAsync(TenantDefinition tenant, string issuer)
            => Task.FromResult(Options.TrustedIssuers.FirstOrDefault(trusted => trusted.Issuer == issuer));

        public IAsyncEnumerable<JsonWebKey> GetSigningKeysAsync(
            TenantDefinition tenant, string issuer, bool refetch = false)
            => (issuer == AssertionIssuer
                ? new JsonWebKey[] { AssertionKey.Sanitize(includePrivateKeys: false) }
                : []).ToAsyncEnumerable();
    }
}
