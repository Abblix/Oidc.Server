// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Model;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

/// <summary>
/// A host that configures no issuer and supplies no license, so the issuer follows the address of each request.
/// </summary>
/// <remarks>
/// Runs apart from the other tests, since what the license check has counted is process-wide.
/// </remarks>
[Collection(nameof(RequestBasedIssuerTests))]
[CollectionDefinition(nameof(RequestBasedIssuerTests), DisableParallelization = true)]
public sealed class RequestBasedIssuerTests(TestFactory factory) : TestBase(factory)
{
    private const string OtherHost = "other.example.com";

    /// <summary>
    /// Discovery and token issuance go on being served at the first address after a request under another one.
    /// </summary>
    [Fact]
    public async Task The_issuer_served_first_is_still_served_after_a_request_under_another_host()
    {
        await using var host = Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
            services.PostConfigure<OidcOptions>(options => options.Issuer = null)));
        using var client = host.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = TestServerAddress.BaseAddress,
        });

        // After the host has started, because starting it loads the license of the test host
        using var unlicensed = new UnlicensedScope();

        var discovery = await FetchDiscoveryAsync(client);
        Assert.Equal(HttpStatusCode.OK, await RequestTokenAsync(client, discovery.TokenEndpoint));

        using var underOtherHost = new HttpRequestMessage(HttpMethod.Get, "/.well-known/openid-configuration");
        underOtherHost.Headers.Host = OtherHost;
        await Assert.ThrowsAsync<InvalidOperationException>(
            () => client.SendAsync(underOtherHost, TestContext.Current.CancellationToken));

        await FetchDiscoveryAsync(client);
        Assert.Equal(HttpStatusCode.OK, await RequestTokenAsync(client, discovery.TokenEndpoint));
    }

    private static async Task<HttpStatusCode> RequestTokenAsync(HttpClient client, Uri tokenEndpoint)
    {
        using var form = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.ClientCredentials,
            [ClientRequest.Parameters.ClientId] = TestConstants.ClientCredentialsClientId,
            [ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret,
        });
        using var response = await client.PostAsync(tokenEndpoint, form, TestContext.Current.CancellationToken);
        return response.StatusCode;
    }
}
