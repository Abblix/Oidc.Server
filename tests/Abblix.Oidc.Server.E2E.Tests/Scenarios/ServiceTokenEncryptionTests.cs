// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net.Http.Headers;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Model;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Xunit;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

public class ServiceTokenEncryptionTests(TestFactory factory) : TestBase(factory)
{
    // Encryption is the default: opaque to third parties, read by the server's own UserInfo endpoint
    [Fact]
    public async Task EncryptionKeyConfigured_AccessTokenEncryptedByDefault_AndConsumedByOwnUserInfo()
    {
        await using var host = CreateHost(_ => { });
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        var tokens = await ObtainConfidentialOfflineTokensAsync(client, discovery);
        var accessToken = tokens[TokenResponse.Parameters.AccessToken]!.GetValue<string>();

        Assert.Equal(5, SegmentCount(accessToken));

        using var request = new HttpRequestMessage(HttpMethod.Get, discovery.UserInfoEndpoint);
        request.Headers.Authorization = new AuthenticationHeaderValue(TokenTypes.Bearer, accessToken);
        var response = await client.SendAsync(request, TestContext.Current.CancellationToken);

        Assert.True(
            response.IsSuccessStatusCode,
            $"/userinfo rejected the encrypted access token: {(int)response.StatusCode} " +
            await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task AccessTokenEncryptionDisabled_AccessTokenSignedOnly_RefreshStillEncrypted()
    {
        await using var host = CreateHost(options => options.ServiceTokens.AccessToken.Encrypt = false);
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        var tokens = await ObtainConfidentialOfflineTokensAsync(client, discovery);
        var accessToken = tokens[TokenResponse.Parameters.AccessToken]!.GetValue<string>();
        var refreshToken = tokens[TokenResponse.Parameters.RefreshToken]!.GetValue<string>();

        Assert.Equal(3, SegmentCount(accessToken));
        Assert.Equal(5, SegmentCount(refreshToken));

        var refreshed = await ExchangeCodeForTokensAsync(client, discovery, new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.RefreshToken,
            [TokenRequest.Parameters.RefreshToken] = refreshToken,
            [ClientRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
            [ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret,
        });

        Assert.NotNull(refreshed[TokenResponse.Parameters.AccessToken]);
    }

    // The key is generated once and captured, so the same pair encrypts and later decrypts within the host
    private WebApplicationFactory<Program> CreateHost(Action<OidcOptions> configure)
    {
        var encryptionKey = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Encryption);
        return Factory.WithWebHostBuilder(builder =>
            builder.ConfigureTestServices(services =>
            {
                services.PostConfigure<TestTenantSettings>(tenant => tenant.EncryptionKeys = [encryptionKey]);
                services.AddSingleton<IPostConfigureOptions<OidcOptions>>(_ =>
                    new PostConfigureOptions<OidcOptions>(Options.DefaultName, configure));
            }));
    }

    private static HttpClient CreateClientFor(WebApplicationFactory<Program> host)
        => host.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = TestServerAddress.BaseAddress,
        });

    private static int SegmentCount(string jwt) => jwt.Split('.').Length;

    // Does not observe ValidateOnStart: the composition reads IOptions<OidcOptions>.Value at startup anyway
    [Fact]
    public void StartupIsRefusedWhenEncryptionIsRequiredWithoutAnyKey()
    {
        using var host = Factory.WithWebHostBuilder(builder =>
            builder.ConfigureTestServices(services =>
            {
                services.PostConfigure<TestTenantSettings>(tenant => tenant.EncryptionKeys = []);
                services.AddSingleton<IPostConfigureOptions<OidcOptions>>(_ =>
                    new PostConfigureOptions<OidcOptions>(
                        Options.DefaultName,
                        options => options.ServiceTokens.AccessToken.Encrypt = true));
            }));

        var exception = Assert.Throws<OptionsValidationException>(() => CreateClientFor(host));

        Assert.Contains(exception.Failures, f => f.Contains("AccessToken.Encrypt is true"));
    }
}
