// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Buffers.Text;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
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
using Microsoft.Extensions.Logging;
using Xunit;

using RegistrationMembers = Abblix.Oidc.Server.Model.ClientRegistrationRequest.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

/// <summary>
/// The records of fetching a key set stay on one line whatever the issuer of an assertion or the registered address of
/// the key set holds.
/// </summary>
public class LoggedKeySetFetchTests(TestFactory factory) : TestBase(factory)
{
    private const string BearerClientId = "e2e-logged-issuer";
    private const string Issuer = "https://idp.example.com";
    private const string JwksUri = $"{Issuer}/jwks";
    private const string SecondLine = "second line";
    private const string TwoLineIssuer = $"{Issuer}?\r\n{SecondLine}";

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task The_issuer_of_a_bearer_assertion_is_recorded_on_one_line(bool answered)
    {
        var log = new RecordingLoggerProvider();
        await using var host = CreateHost(log, answered);
        var client = CreateClient(host);
        var discovery = await FetchDiscoveryAsync(client);

        using var response = await FormPostHelpers.PostFormAsync(
            client,
            discovery.TokenEndpoint,
            [
                new(TokenRequest.Parameters.GrantType, GrantTypes.JwtBearer),
                new(TokenRequest.Parameters.Assertion, AssertionOf(
                    TwoLineIssuer, "e2e-subject", discovery.TokenEndpoint.OriginalString)),
                new(ClientRequest.Parameters.ClientId, BearerClientId),
                new(ClientRequest.Parameters.ClientSecret, TestConstants.ConfidentialClientSecret),
            ]);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        AssertRecordedOnOneLine(log);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task The_registered_address_of_a_key_set_is_recorded_on_one_line(bool answered)
    {
        var log = new RecordingLoggerProvider();
        await using var host = CreateHost(log, answered);
        var client = CreateClient(host);
        var discovery = await FetchDiscoveryAsync(client);
        var registered = await RegisterClientAsync(client, discovery, new JsonObject
        {
            [RegistrationMembers.ClientName] = $"logged-{Guid.NewGuid():N}",
            [RegistrationMembers.ResponseTypes] = new JsonArray(),
            [RegistrationMembers.GrantTypes] = new JsonArray(GrantTypes.ClientCredentials),
            [RegistrationMembers.TokenEndpointAuthMethod] = ClientAuthenticationMethods.PrivateKeyJwt,
            [RegistrationMembers.JwksUri] = $"{JwksUri}?\r\n{SecondLine}",
        });
        var clientId = registered[ClientRegistrationResponse.Parameters.ClientId]!.GetValue<string>();
        log.Records.Clear();

        using var response = await FormPostHelpers.PostFormAsync(
            client,
            discovery.TokenEndpoint,
            [
                new(TokenRequest.Parameters.GrantType, GrantTypes.ClientCredentials),
                new(ClientRequest.Parameters.ClientAssertionType, ClientAssertionTypes.JwtBearer),
                new(ClientRequest.Parameters.ClientAssertion, AssertionOf(
                    clientId, clientId, discovery.Issuer.OriginalString)),
            ]);

        Assert.False(response.IsSuccessStatusCode);
        AssertRecordedOnOneLine(log);
    }

    private static void AssertRecordedOnOneLine(RecordingLoggerProvider log)
    {
        var records = log.Records
            .Where(record => record.Text.Contains(SecondLine, StringComparison.Ordinal))
            .ToArray();

        // The fetch is announced, then answered or failed
        Assert.True(records
            .Where(record => record.Text.Contains(JwksUri, StringComparison.Ordinal))
            .DistinctBy(record => record.Id)
            .Count() >= 2);
        Assert.All(records, record => Assert.DoesNotContain(record.Text, char.IsControl));
    }

    // The keys are asked for before the signature is judged, so any signature reaches the records.
    private static string AssertionOf(string issuer, string subject, string audience)
    {
        var now = TimeProvider.System.GetUtcNow();
        var header = new JsonObject { [JwtClaimTypes.Algorithm] = SigningAlgorithms.RS256 };
        var payload = new JsonObject
        {
            [JwtClaimTypes.JwtId] = Guid.NewGuid().ToString("N"),
            [JwtClaimTypes.Issuer] = issuer,
            [JwtClaimTypes.Subject] = subject,
            [JwtClaimTypes.Audience] = audience,
            [JwtClaimTypes.IssuedAt] = now.ToUnixTimeSeconds(),
            [JwtClaimTypes.ExpiresAt] = now.AddMinutes(1).ToUnixTimeSeconds(),
        };

        return string.Join('.', Encode(header.ToJsonString()), Encode(payload.ToJsonString()), Encode("signature"));
    }

    private static string Encode(string text) => Base64Url.EncodeToString(Encoding.UTF8.GetBytes(text));

    private static HttpClient CreateClient(WebApplicationFactory<Program> host) => host.CreateClient(
        new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = TestServerAddress.BaseAddress,
        });

    private WebApplicationFactory<Program> CreateHost(ILoggerProvider log, bool answered) => Factory.WithWebHostBuilder(
        builder => builder.ConfigureTestServices(services =>
        {
            services.AddKeyedSingleton<ISecureHttpFetcher>(KeySetOwners.Issuer, new KeySetServer(answered));
            services.AddKeyedSingleton<ISecureHttpFetcher>(KeySetOwners.Client, new KeySetServer(answered));
            services.AddLogging(logging => logging
                .AddProvider(log)
                .AddFilter<RecordingLoggerProvider>(nameof(Abblix), LogLevel.Trace));
            services.PostConfigure<OidcOptions>(options =>
            {
                options.JwtBearer = new JwtBearerOptions
                {
                    TrustedIssuers = [new TrustedIssuer { Issuer = TwoLineIssuer, JwksUri = new Uri(JwksUri) }],
                };
                options.Clients = [.. options.Clients, BearerClient()];
            });
        }));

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

    // Answers with a key set holding no key, or with a refusal.
    private sealed class KeySetServer(bool answered) : ISecureHttpFetcher
    {
        public Task<Result<T, OidcError>> FetchAsync<T>(Uri uri)
            => Task.FromResult<Result<T, OidcError>>(answered
                ? (T)(object)new JsonWebKeySet([])
                : new OidcError(ErrorCodes.InvalidRequest, "The key set is not served."));
    }
}
