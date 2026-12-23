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
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.Storages;
using Abblix.Oidc.Server.Features.Tokens.Revocation;
using Abblix.Oidc.Server.Model;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

// RFC 6749 section 4.1.2: a code used twice revokes what was issued from it.
public class AuthorizationCodeReuseTests(TestFactory factory) : TestBase(factory)
{
    [Fact]
    public async Task A_code_reused_again_after_a_store_failure_revokes_what_it_issued()
    {
        var failure = new OneTimeFailure();
        await using var host = Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
        {
            services.AddSingleton(failure);
            services.Decorate<ITokenRegistry, FailingTokenRegistry>();
        }));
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
        var issued = await ExchangeCodeForTokensAsync(client, discovery, redemption);

        failure.Armed = true;
        await AssertFailsAsync(() => FormPostHelpers.PostFormAsync(client, discovery.TokenEndpoint, redemption));
        Assert.False(failure.Armed);
        await AssertInvalidGrantAsync(await FormPostHelpers.PostFormAsync(client, discovery.TokenEndpoint, redemption));

        await AssertInvalidGrantAsync(await RefreshAsync(
            client, discovery, issued[TokenResponse.Parameters.RefreshToken]!.GetValue<string>()));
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
}
