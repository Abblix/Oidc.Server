// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.Model;
using Abblix.Oidc.Server.Endpoints.Introspection.Interfaces;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Xunit;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

// A token naming no tenant, as one issued before 3.0, is a genuine one re-signed with the tenant's key without the
// claim; the same token re-signed unchanged is the control that the re-signing keeps it acceptable.
public class RefreshTokenTenantTests(TestFactory factory) : TestBase(factory)
{
    // The claim the server names the tenant under, which this project cannot reference
    private const string TenantClaim = "abblix_tenant";

    // The claim the server keeps a refresh token's resources under, which this project cannot reference
    private const string ResourcesClaim = "abblix_resources";
    private const string ErrorMember = ErrorResponse.Parameters.Error;

    private static readonly IServiceProvider JwtServices = BuildJwtServices();

    private static ServiceProvider BuildJwtServices()
    {
        var services = new ServiceCollection();
        services.AddSingleton(TimeProvider.System);
        services.AddLogging();
        services.AddJsonWebTokens();
        return services.BuildServiceProvider();
    }

    [Fact]
    public async Task ARefreshTokenNamingTheTenant_IsRenewed_AndTheRenewedOneNamesIt()
    {
        var (client, discovery, tokens) = await GenuineAsync();

        var (status, body) = await RefreshReadAsync(client, discovery, await ResignAsync(RefreshTokenOf(tokens), _ => { }));

        Assert.Equal(HttpStatusCode.OK, status);
        Assert.Equal(TestTenantSettings.TenantId, DecodeJwtPayload(RefreshTokenOf(body!))[TenantClaim]!.GetValue<string>());
    }

    [Fact]
    public async Task ARefreshTokenNamingNoTenant_IsNotRenewed()
    {
        var (client, discovery, tokens) = await GenuineAsync();

        var (status, body) = await RefreshReadAsync(client, discovery, await WithoutTenantAsync(tokens));

        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal(ErrorCodes.InvalidGrant, body![ErrorMember]!.GetValue<string>());
    }

    [Fact]
    public async Task ARefreshTokenNamingNoTenant_IsNotExchanged()
    {
        var (client, discovery, tokens) = await GenuineAsync();

        var (controlStatus, _) = await ExchangeAsync(
            client, discovery, await ResignAsync(RefreshTokenOf(tokens), _ => { }));
        var (status, body) = await ExchangeAsync(client, discovery, await WithoutTenantAsync(tokens));

        Assert.Equal(HttpStatusCode.OK, controlStatus);
        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal(ErrorCodes.InvalidRequest, body![ErrorMember]!.GetValue<string>());
    }

    [Fact]
    public async Task ARefreshTokenNamingNoTenant_IsIntrospectedAsInactive()
    {
        var (client, discovery, tokens) = await GenuineAsync();

        var control = await IntrospectAsync(
            client,
            discovery,
            await ResignAsync(RefreshTokenOf(tokens), _ => { }),
            TestConstants.ConfidentialClientId);
        var withoutTenant = await IntrospectAsync(
            client,
            discovery,
            await WithoutTenantAsync(tokens),
            TestConstants.ConfidentialClientId);

        Assert.True(control[IntrospectionSuccess.Parameters.Active]!.GetValue<bool>());
        Assert.False(withoutTenant[IntrospectionSuccess.Parameters.Active]!.GetValue<bool>());
    }

    // Revoking a token naming no tenant must record nothing, so the genuine one sharing its id still renews.
    [Theory]
    [InlineData(false, HttpStatusCode.OK)]
    [InlineData(true, HttpStatusCode.BadRequest)]
    public async Task RevokingARefreshToken_StopsItsGrant_OnlyWhenItNamesTheTenant(
        bool namesTheTenant,
        HttpStatusCode renewal)
    {
        var (client, discovery, tokens) = await GenuineAsync();
        var revoked = namesTheTenant
            ? await ResignAsync(RefreshTokenOf(tokens), _ => { })
            : await WithoutTenantAsync(tokens);

        var (revocation, _) = await PostAsync(client, discovery.RevocationEndpoint!, new()
        {
            [RevocationRequest.Parameters.Token] = revoked,
            [ClientRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
            [ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret,
        });
        var (status, _) = await RefreshReadAsync(client, discovery, RefreshTokenOf(tokens));

        Assert.Equal(HttpStatusCode.OK, revocation);
        Assert.Equal(renewal, status);
    }

    // The tenant claim stays in the refresh token and must not reach a resource server.
    [Fact]
    public async Task TheAccessTokenIssuedForARefreshToken_DoesNotNameTheTenant()
    {
        var (client, discovery, tokens) = await GenuineAsync();

        var (status, body) = await RefreshReadAsync(client, discovery, RefreshTokenOf(tokens));
        var accessToken = body![TokenResponse.Parameters.AccessToken]!.GetValue<string>();
        var introspected = await IntrospectAsync(client, discovery, accessToken, TestConstants.ConfidentialClientId);

        Assert.Equal(HttpStatusCode.OK, status);
        Assert.Null(DecodeJwtPayload(accessToken)[TenantClaim]);
        Assert.Null(introspected[TenantClaim]);
    }

    [Fact]
    public async Task AtATenantCreatedAgain_ARefreshTokenNamingTheTenantAlone_IsNotRenewed()
    {
        await using var host = Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
            services.PostConfigure<TestTenantSettings>(tenant => tenant.Generation = "g7")));
        var client = host.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = TestServerAddress.BaseAddress,
        });
        var discovery = await FetchDiscoveryAsync(client);
        var tokens = await ObtainConfidentialOfflineTokensAsync(client, discovery);

        var tenantAlone = await ResignAsync(
            RefreshTokenOf(tokens),
            payload => payload[TenantClaim] = TestTenantSettings.TenantId,
            host.Services);
        var (refused, body) = await RefreshReadAsync(client, discovery, tenantAlone);
        var (renewed, _) = await RefreshReadAsync(client, discovery, RefreshTokenOf(tokens));

        Assert.Equal(HttpStatusCode.BadRequest, refused);
        Assert.Equal(ErrorCodes.InvalidGrant, body![ErrorMember]!.GetValue<string>());
        Assert.Equal(HttpStatusCode.OK, renewed);
    }

    // The audience names this server, so a resource server refuses this token; a claim keeps the resource.
    [Fact]
    public async Task ARefreshTokenOfAResourceGrant_NamesThisServer_AndRenewsForTheResource()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var tokens = await ObtainResourceGrantTokensAsync(client, discovery);
        var payload = DecodeJwtPayload(RefreshTokenOf(tokens));

        var (status, body) = await RefreshReadAsync(client, discovery, RefreshTokenOf(tokens));

        Assert.Equal([discovery.Issuer.OriginalString], ExtractAudiences(payload));
        Assert.Equal(TestConstants.ApiResource, payload[ResourcesClaim]!.AsArray().Single()!.GetValue<string>());
        Assert.Equal(HttpStatusCode.OK, status);
        Assert.Equal(
            [TestConstants.ApiResource],
            ExtractAudiences(DecodeJwtPayload(body![TokenResponse.Parameters.AccessToken]!.GetValue<string>())));
    }

    // A token as 3.0 issued it: the resource in the audience and no resources claim. Its readers skip the audience
    // check only, so another issuer is still refused.
    [Theory]
    [InlineData(false, HttpStatusCode.OK)]
    [InlineData(true, HttpStatusCode.BadRequest)]
    public async Task ARefreshTokenHoldingItsResourceInTheAudience_IsRenewedForIt_OnlyUnderThisIssuer(
        bool anotherIssuer,
        HttpStatusCode expected)
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var tokens = await ObtainResourceGrantTokensAsync(client, discovery);

        var resigned = await ResignAsync(
            RefreshTokenOf(tokens),
            payload =>
            {
                payload[JwtClaimTypes.Audience] = TestConstants.ApiResource;
                payload.Remove(ResourcesClaim);
                if (anotherIssuer)
                    payload[IanaClaimTypes.Iss] = "https://another.example.com";
            });
        var (status, body) = await RefreshReadAsync(client, discovery, resigned);

        Assert.Equal(expected, status);
        if (status == HttpStatusCode.OK)
        {
            Assert.Equal(
                [TestConstants.ApiResource],
                ExtractAudiences(DecodeJwtPayload(body![TokenResponse.Parameters.AccessToken]!.GetValue<string>())));
        }
    }

    [Fact]
    public async Task TheAccessTokenIssuedForARefreshToken_DoesNotCarryTheServersResourcesClaim()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var tokens = await ObtainResourceGrantTokensAsync(client, discovery);

        var (_, body) = await RefreshReadAsync(client, discovery, RefreshTokenOf(tokens));

        Assert.Null(DecodeJwtPayload(body![TokenResponse.Parameters.AccessToken]!.GetValue<string>())[ResourcesClaim]);
    }

    private async Task<(HttpClient Client, DiscoveryDocument Discovery, JsonObject Tokens)> GenuineAsync()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var tokens = await ObtainConfidentialOfflineTokensAsync(client, discovery);
        return (client, discovery, tokens);
    }

    private static string RefreshTokenOf(JsonObject tokens)
        => tokens[TokenResponse.Parameters.RefreshToken]!.GetValue<string>();

    private Task<string> WithoutTenantAsync(JsonObject tokens)
        => ResignAsync(RefreshTokenOf(tokens), payload => payload.Remove(TenantClaim));

    private async Task<string> ResignAsync(string jwt, Action<JsonObject> edit, IServiceProvider? host = null)
    {
        var parts = jwt.Split('.');
        var header = JsonNode.Parse(Encoding.UTF8.GetString(Base64UrlDecode(parts[0])))!.AsObject();
        var payload = JsonNode.Parse(Encoding.UTF8.GetString(Base64UrlDecode(parts[1])))!.AsObject();
        edit(payload);

        var key = (host ?? Factory.Services).GetRequiredService<IOptions<TestTenantSettings>>().Value.SigningKeys.First();
        var token = new JsonWebToken
        {
            Header = new JsonWebTokenHeader(header),
            Payload = new JsonWebTokenPayload(payload),
        };
        return await JwtServices.GetRequiredService<IJsonWebTokenCreator>().IssueAsync(token, key);
    }

    private static Task<(HttpStatusCode, JsonObject?)> RefreshReadAsync(
        HttpClient client,
        DiscoveryDocument discovery,
        string refreshToken)
        => PostAsync(client, discovery.TokenEndpoint, new()
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.RefreshToken,
            [TokenRequest.Parameters.RefreshToken] = refreshToken,
            [ClientRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
            [ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret,
        });

    private static Task<(HttpStatusCode, JsonObject?)> ExchangeAsync(
        HttpClient client,
        DiscoveryDocument discovery,
        string refreshToken)
        => PostAsync(client, discovery.TokenEndpoint, new()
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.TokenExchange,
            [TokenRequest.Parameters.SubjectToken] = refreshToken,
            [TokenRequest.Parameters.SubjectTokenType] = TokenExchangeTokenTypes.RefreshToken,
            [ClientRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
            [ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret,
        });

    private static async Task<(HttpStatusCode, JsonObject?)> PostAsync(
        HttpClient client,
        Uri uri,
        Dictionary<string, string> form)
    {
        var response = await FormPostHelpers.PostFormAsync(client, uri, form);
        var raw = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        return (response.StatusCode, raw.Length == 0 ? null : JsonNode.Parse(raw)?.AsObject());
    }
}
