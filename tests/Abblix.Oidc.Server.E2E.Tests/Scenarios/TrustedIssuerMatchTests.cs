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
using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.SecureHttpFetch;
using Abblix.Oidc.Server.Model;
using Abblix.Utils;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

// An assertion is accepted from the issuer the host configured, query, fragment and user info included.
public class TrustedIssuerMatchTests(TestFactory factory) : TestBase(factory)
{
    private const string BearerClientId = "e2e-trusted-issuer";
    private const string Issuer = "https://idp.example.com";

    // Uri lowers no letter of a host whose only capital is not ASCII
    private const string NonAsciiIssuer = "https://\u00DCberbank.example";

    private static readonly RsaJsonWebKey Key = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature);

    [Theory]
    [InlineData(Issuer, HttpStatusCode.OK)]
    [InlineData(Issuer + "?realm=other", HttpStatusCode.BadRequest)]
    [InlineData(Issuer + "#other", HttpStatusCode.BadRequest)]
    [InlineData("https://someone@idp.example.com", HttpStatusCode.BadRequest)]
    [InlineData(Issuer + "/", HttpStatusCode.OK)]
    [InlineData("HTTPS://IDP.example.com:443", HttpStatusCode.OK)]
    [InlineData("https://\u00FCberbank.example", HttpStatusCode.OK)]
    [InlineData("https://\u00FCberbank.example?realm=other", HttpStatusCode.BadRequest)]
    public async Task Only_the_configured_issuer_is_trusted(string issuer, HttpStatusCode expected)
    {
        await using var host = Factory.WithWebHostBuilder(
            builder => builder.ConfigureTestServices(services =>
            {
                services.AddKeyedSingleton<ISecureHttpFetcher>(KeySetOwners.Issuer, new KeySetServer());
                services.PostConfigure<OidcOptions>(options =>
                {
                    options.JwtBearer = new JwtBearerOptions
                    {
                        TrustedIssuers =
                        [
                            new TrustedIssuer { Issuer = Issuer, JwksUri = new Uri(Issuer + "/jwks") },
                            new TrustedIssuer { Issuer = NonAsciiIssuer, JwksUri = new Uri(Issuer + "/jwks") },
                        ],
                    };
                    options.Clients = [.. options.Clients, BearerClient()];
                });
            }));
        var client = host.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = TestServerAddress.BaseAddress,
        });
        var discovery = await FetchDiscoveryAsync(client);
        var now = TimeProvider.System.GetUtcNow();
        var assertion = await host.Services.GetRequiredService<IJsonWebTokenCreator>().IssueAsync(
            new JsonWebToken
            {
                Header = { Algorithm = SigningAlgorithms.RS256, KeyId = Key.KeyId },
                Payload =
                {
                    Issuer = issuer,
                    Subject = "e2e-subject",
                    Audiences = [discovery.TokenEndpoint.OriginalString],
                    JwtId = Guid.NewGuid().ToString("N"),
                    IssuedAt = now,
                    ExpiresAt = now.AddMinutes(1),
                },
            },
            Key);

        using var response = await FormPostHelpers.PostFormAsync(
            client,
            discovery.TokenEndpoint,
            [
                new(TokenRequest.Parameters.GrantType, GrantTypes.JwtBearer),
                new(TokenRequest.Parameters.Assertion, assertion),
                new(ClientRequest.Parameters.ClientId, BearerClientId),
                new(ClientRequest.Parameters.ClientSecret, TestConstants.ConfidentialClientSecret),
            ]);

        Assert.Equal(expected, response.StatusCode);
        if (expected != HttpStatusCode.OK)
            Assert.Equal(ErrorCodes.InvalidGrant, await ErrorResponseReader.ErrorCodeOf(response));
    }

    private static ClientInfo BearerClient() => new(BearerClientId)
    {
        ClientSecrets =
        [
            new ClientSecret
            {
                Sha512Hash = SHA512.HashData(Encoding.UTF8.GetBytes(TestConstants.ConfidentialClientSecret)),
            },
        ],
        TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretPost,
        AllowedGrantTypes = [GrantTypes.JwtBearer],
    };

    private sealed class KeySetServer : ISecureHttpFetcher
    {
        public Task<Result<T, OidcError>> FetchAsync<T>(Uri uri)
            => Task.FromResult<Result<T, OidcError>>((T)(object)new JsonWebKeySet([Key.Sanitize(false)]));
    }
}
