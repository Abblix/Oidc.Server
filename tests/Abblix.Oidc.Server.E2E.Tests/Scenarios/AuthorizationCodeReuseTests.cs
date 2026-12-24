// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using System.Net.Http.Headers;
using System.Text.Json.Nodes;
using Abblix.DependencyInjection;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.Model;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Model;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Xunit;
using ResponseParameters = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

/// <summary>
/// RFC 6749 section 4.1.2: a code used twice revokes what was issued from it.
/// </summary>
public class AuthorizationCodeReuseTests(TestFactory factory) : TestBase(factory)
{
    // Shorter than the lifetime of the code
    private static readonly TimeSpan AccessTokenLifetime = TimeSpan.FromSeconds(10);

    // A cache such as the Redis one refuses an entry whose expiry is already past.
    [Fact]
    public async Task A_code_reused_after_its_access_token_expired_revokes_the_refresh_token()
    {
        var clock = new MovableClock();
        await using var host = Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
        {
            services.Replace(ServiceDescriptor.Singleton<TimeProvider>(clock));
            services.Decorate<IDistributedCache, CacheRefusingPastExpiries>();
            services.PostConfigure<OidcOptions>(options =>
            {
                foreach (var client in options.Clients)
                    client.AccessTokenExpiresIn = AccessTokenLifetime;
            });
        }));
        var (client, discovery, redemption, issued) = await RedeemAsync(host);

        clock.Offset = AccessTokenLifetime;
        await AssertInvalidGrantAsync(await FormPostHelpers.PostFormAsync(client, discovery.TokenEndpoint, redemption));

        await AssertInvalidGrantAsync(await RenewAsync(client, discovery, issued));
    }

    // RFC 9700 section 4.2.4: the tokens the first refresh token was renewed into come from the code as well.
    [Fact]
    public async Task A_reused_code_revokes_the_renewed_tokens()
    {
        var (client, discovery, redemption, issued) = await RedeemAsync(Factory);
        using var renewal = await RenewAsync(client, discovery, issued);
        Assert.Equal(HttpStatusCode.OK, renewal.StatusCode);
        var renewed = JsonNode.Parse(await renewal.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))!;
        Assert.Equal(HttpStatusCode.OK, await UserInfoStatusAsync(client, discovery, renewed.AsObject()));

        await AssertInvalidGrantAsync(await FormPostHelpers.PostFormAsync(client, discovery.TokenEndpoint, redemption));

        Assert.Equal(HttpStatusCode.Unauthorized, await UserInfoStatusAsync(client, discovery, renewed.AsObject()));
        await AssertInvalidGrantAsync(await RenewAsync(client, discovery, renewed.AsObject()));
    }

    private static async Task<HttpStatusCode> UserInfoStatusAsync(
        HttpClient client, DiscoveryDocument discovery, JsonObject issued)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, discovery.UserInfoEndpoint);
        request.Headers.Authorization =
            new AuthenticationHeaderValue(TokenTypes.Bearer, issued["access_token"]!.GetValue<string>());
        using var response = await client.SendAsync(request, TestContext.Current.CancellationToken);
        return response.StatusCode;
    }

    private sealed record RedeemedCode(
        HttpClient Client, DiscoveryDocument Discovery, Dictionary<string, string> Redemption, JsonObject Issued);

    private static async Task<RedeemedCode> RedeemAsync(WebApplicationFactory<Program> host)
    {
        var client = host.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = TestServerAddress.BaseAddress,
        });
        var discovery = await FetchDiscoveryAsync(client);
        var (verifier, challenge) = GeneratePkcePair();
        var redemption = new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.AuthorizationCode,
            [TokenRequest.Parameters.Code] = await AuthorizeAndExtractCodeAsync(client, discovery, new()
            {
                [AuthorizationRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
                [AuthorizationRequest.Parameters.ResponseType] = ResponseTypes.Code,
                [AuthorizationRequest.Parameters.RedirectUri] = TestConstants.RedirectUri,
                [AuthorizationRequest.Parameters.Scope] = $"{Scopes.OpenId} {Scopes.OfflineAccess}",
                [AuthorizationRequest.Parameters.CodeChallenge] = challenge,
                [AuthorizationRequest.Parameters.CodeChallengeMethod] = CodeChallengeMethods.S256,
            }),
            [TokenRequest.Parameters.RedirectUri] = TestConstants.RedirectUri,
            [TokenRequest.Parameters.CodeVerifier] = verifier,
            [ClientRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
            [ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret,
        };
        return new RedeemedCode(
            client, discovery, redemption, await ExchangeCodeForTokensAsync(client, discovery, redemption));
    }

    private static Task<HttpResponseMessage> RenewAsync(
        HttpClient client, DiscoveryDocument discovery, JsonObject issued)
        => FormPostHelpers.PostFormAsync(client, discovery.TokenEndpoint, new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.RefreshToken,
            [TokenRequest.Parameters.RefreshToken] = issued["refresh_token"]!.GetValue<string>(),
            [ClientRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
            [ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret,
        });

    private static async Task AssertInvalidGrantAsync(HttpResponseMessage response)
    {
        using (response)
        {
            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
            var body = JsonNode.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
            Assert.Equal(ErrorCodes.InvalidGrant, body![ResponseParameters.Error]!.GetValue<string>());
        }
    }

    private sealed class MovableClock : TimeProvider
    {
        public TimeSpan Offset { get; set; }

        public override DateTimeOffset GetUtcNow() => System.GetUtcNow() + Offset;
    }

    private sealed class CacheRefusingPastExpiries(IDistributedCache inner, TimeProvider clock) : IDistributedCache
    {
        public byte[]? Get(string key) => inner.Get(key);

        public Task<byte[]?> GetAsync(string key, CancellationToken token = default) => inner.GetAsync(key, token);

        public void Refresh(string key) => inner.Refresh(key);

        public Task RefreshAsync(string key, CancellationToken token = default) => inner.RefreshAsync(key, token);

        public void Remove(string key) => inner.Remove(key);

        public Task RemoveAsync(string key, CancellationToken token = default) => inner.RemoveAsync(key, token);

        public void Set(string key, byte[] value, DistributedCacheEntryOptions options)
        {
            Refuse(options);
            inner.Set(key, value, options);
        }

        public Task SetAsync(
            string key, byte[] value, DistributedCacheEntryOptions options, CancellationToken token = default)
        {
            Refuse(options);
            return inner.SetAsync(key, value, options, token);
        }

        private void Refuse(DistributedCacheEntryOptions options)
        {
            if (options.AbsoluteExpiration <= clock.GetUtcNow())
                throw new ArgumentOutOfRangeException(nameof(options));
        }
    }
}
