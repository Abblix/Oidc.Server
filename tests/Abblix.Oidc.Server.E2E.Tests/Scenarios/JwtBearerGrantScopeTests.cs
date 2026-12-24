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
using Abblix.DependencyInjection;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.JwtBearer;
using Abblix.Oidc.Server.Model;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Xunit;
using ResponseParameters = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

/// <summary>
/// The scope of a JWT bearer grant (RFC 7523) is judged before its assertion is recorded as used.
/// </summary>
public class JwtBearerGrantScopeTests(TestFactory factory) : TestBase(factory)
{
    private const string ClientId = "e2e-bearer";
    private const string AssertionIssuer = "https://idp.example.com";

    private static readonly RsaJsonWebKey AssertionKey = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature);

    /// <summary>
    /// A grant refused a scope it may not have is granted when the same assertion is presented again without it.
    /// </summary>
    [Fact]
    public async Task An_assertion_refused_a_scope_is_granted_without_it()
    {
        await using var host = CreateHost();
        var client = host.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = TestServerAddress.BaseAddress,
        });
        var discovery = await FetchDiscoveryAsync(client);
        var now = host.Services.GetRequiredService<TimeProvider>().GetUtcNow();
        var assertion = await host.Services.GetRequiredService<IJsonWebTokenCreator>().IssueAsync(
            new JsonWebToken
            {
                Header = { Algorithm = SigningAlgorithms.RS256, KeyId = AssertionKey.KeyId },
                Payload =
                {
                    JwtId = Guid.NewGuid().ToString("N"),
                    Issuer = AssertionIssuer,
                    Subject = "e2e-subject",
                    Audiences = [discovery.TokenEndpoint.OriginalString],
                    IssuedAt = now,
                    ExpiresAt = now.AddMinutes(5),
                },
            },
            AssertionKey);
        KeyValuePair<string, string>[] grant =
        [
            new(TokenRequest.Parameters.GrantType, GrantTypes.JwtBearer),
            new(TokenRequest.Parameters.Assertion, assertion),
            new(ClientRequest.Parameters.ClientId, ClientId),
            new(ClientRequest.Parameters.ClientSecret, TestConstants.ConfidentialClientSecret),
        ];

        using var refused = await FormPostHelpers.PostFormAsync(
            client, discovery.TokenEndpoint, [.. grant, new(TokenRequest.Parameters.Scope, "not-declared")]);
        var body = JsonNode.Parse(await refused.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))!;
        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(ErrorCodes.InvalidScope, body[ResponseParameters.Error]?.GetValue<string>());

        using var granted = await FormPostHelpers.PostFormAsync(client, discovery.TokenEndpoint, grant);
        await AssertAnsweredAsync(granted);
    }

    private WebApplicationFactory<Program> CreateHost() => Factory.WithWebHostBuilder(
        builder => builder.ConfigureTestServices(services =>
        {
            services.Decorate<IJwtBearerIssuerProvider, InlineKeyIssuerProvider>();
            services.PostConfigure<OidcOptions>(options =>
            {
                options.JwtBearer = new JwtBearerOptions
                {
                    TrustedIssuers =
                    [
                        new TrustedIssuer { Issuer = AssertionIssuer, JwksUri = new Uri(AssertionIssuer + "/jwks") },
                    ],
                };
                options.Clients =
                [
                    .. options.Clients,
                    new ClientInfo(ClientId)
                    {
                        ClientSecrets =
                        [
                            new ClientSecret
                            {
                                Sha512Hash = SHA512.HashData(
                                    Encoding.UTF8.GetBytes(TestConstants.ConfidentialClientSecret)),
                            },
                        ],
                        TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretPost,
                        AllowedGrantTypes = [GrantTypes.JwtBearer],
                    },
                ];
            });
        }));

    /// <summary>
    /// The library's own provider with the assertion key held in memory in place of the issuer's JWKS URI.
    /// </summary>
    private sealed class InlineKeyIssuerProvider(IJwtBearerIssuerProvider inner) : IJwtBearerIssuerProvider
    {
        public JwtBearerOptions Options => inner.Options;

        public Task<bool> IsTrustedIssuerAsync(string issuer) => inner.IsTrustedIssuerAsync(issuer);

        public Task<TrustedIssuer?> GetTrustedIssuerAsync(string issuer) => inner.GetTrustedIssuerAsync(issuer);

        public IAsyncEnumerable<JsonWebKey> GetSigningKeysAsync(string issuer)
            => new JsonWebKey[] { AssertionKey.Sanitize(includePrivateKeys: false) }.ToAsyncEnumerable();

        public Task<bool> IsReplayedAsync(string jti, DateTimeOffset? expiresAt) => inner.IsReplayedAsync(jti, expiresAt);
    }
}
