// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using System.Text.Json.Nodes;
using Abblix.DependencyInjection;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.Model;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.Storages;
using Abblix.Oidc.Server.Features.Tokens.Revocation;
using Abblix.Oidc.Server.Model;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Time.Testing;
using Xunit;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

// RFC 6749 section 4.1.2: a code used twice revokes what was issued from it.
public class AuthorizationCodeReuseTests(TestFactory factory) : TestBase(factory)
{
    // Shorter than the lifetime of the code
    private static readonly TimeSpan AccessTokenLifetime = TimeSpan.FromSeconds(10);

    [Fact]
    public async Task A_code_reused_again_after_a_store_failure_revokes_what_it_issued()
    {
        var failure = new OneTimeFailure();
        await using var host = Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
        {
            services.AddSingleton(failure);
            services.Decorate<ITokenRegistry, FailingTokenRegistry>();
        }));
        var (client, discovery, redemption, issued) = await RedeemAsync(host);

        failure.Armed = true;
        await AssertFailsAsync(() => FormPostHelpers.PostFormAsync(client, discovery.TokenEndpoint, redemption));
        Assert.False(failure.Armed);
        await AssertInvalidGrantAsync(await FormPostHelpers.PostFormAsync(client, discovery.TokenEndpoint, redemption));

        await AssertInvalidGrantAsync(await RefreshAsync(
            client, discovery, issued[TokenResponse.Parameters.RefreshToken]!.GetValue<string>()));
    }

    // A cache such as the Redis one refuses an entry whose expiry is already past.
    [Fact]
    public async Task A_code_reused_after_its_access_token_expired_revokes_the_refresh_token()
    {
        var clock = new FakeTimeProvider(TimeProvider.System.GetUtcNow());
        await using var host = Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
        {
            services.Replace(ServiceDescriptor.Singleton<TimeProvider>(clock));
            services.Decorate<IDistributedCache, CacheRefusingPastExpiries>();
            services.PostConfigure<OidcOptions>(options =>
            {
                foreach (var client in options.Tenants.SelectMany(tenant => tenant.Clients))
                    client.AccessTokenExpiresIn = AccessTokenLifetime;
            });
        }));
        var (client, discovery, redemption, issued) = await RedeemAsync(host);

        clock.Advance(AccessTokenLifetime);
        await AssertInvalidGrantAsync(await FormPostHelpers.PostFormAsync(client, discovery.TokenEndpoint, redemption));

        await AssertInvalidGrantAsync(await RefreshAsync(
            client, discovery, issued[TokenResponse.Parameters.RefreshToken]!.GetValue<string>()));
    }

    private static async Task<(HttpClient Client, DiscoveryDocument Discovery, Dictionary<string, string> Redemption, JsonObject Issued)>
        RedeemAsync(WebApplicationFactory<Program> host)
    {
        var client = host.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = TestServerAddress.BaseAddress,
        });
        var discovery = await FetchDiscoveryAsync(client);
        var (verifier, challenge) = GeneratePkcePair();
        var parameters = CodeFlowParameters(TestConstants.ConfidentialClientId, challenge);
        parameters[AuthorizationRequest.Parameters.Scope] = $"{Scopes.OpenId} {Scopes.OfflineAccess}";
        var redemption = new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.AuthorizationCode,
            [TokenRequest.Parameters.Code] = await AuthorizeAndExtractCodeAsync(client, discovery, parameters),
            [TokenRequest.Parameters.RedirectUri] = TestConstants.RedirectUri,
            [TokenRequest.Parameters.CodeVerifier] = verifier,
            [ClientRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
            [ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret,
        };
        return (client, discovery, redemption, await ExchangeCodeForTokensAsync(client, discovery, redemption));
    }

    // The test server raises the fault or answers it, as the pipeline decides.
    private static async Task AssertFailsAsync(Func<Task<HttpResponseMessage>> requestAsync)
    {
        try
        {
            using var response = await requestAsync();
            Assert.Equal(HttpStatusCode.InternalServerError, response.StatusCode);
        }
        catch (TimeoutException)
        {
            // Raised by FailingTokenRegistry
        }
    }

    private static async Task AssertInvalidGrantAsync(HttpResponseMessage response)
    {
        using (response)
        {
            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
            var body = JsonNode.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
            Assert.Equal(ErrorCodes.InvalidGrant, body![ErrorResponse.Parameters.Error]!.GetValue<string>());
        }
    }

    private sealed class OneTimeFailure
    {
        public bool Armed { get; set; }
    }

    private sealed class FailingTokenRegistry(ITokenRegistry inner, OneTimeFailure failure) : ITokenRegistry
    {
        public Task<JsonWebTokenStatus> GetStatusAsync(TenantDefinition tenant, string jwtId)
            => inner.GetStatusAsync(tenant, jwtId);

        public Task SetStatusAsync(
            TenantDefinition tenant, string jwtId, JsonWebTokenStatus status, DateTimeOffset expiresAt)
        {
            if (status == JsonWebTokenStatus.Revoked && failure.Armed)
            {
                failure.Armed = false;
                throw new TimeoutException();
            }

            return inner.SetStatusAsync(tenant, jwtId, status, expiresAt);
        }

        public Task<bool> TrySetStatusAsync(
            TenantDefinition tenant, string jwtId, JsonWebTokenStatus status, DateTimeOffset expiresAt)
            => inner.TrySetStatusAsync(tenant, jwtId, status, expiresAt);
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
