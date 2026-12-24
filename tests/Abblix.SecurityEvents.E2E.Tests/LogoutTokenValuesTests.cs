// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Buffers.Text;
using System.Diagnostics.CodeAnalysis;
using System.Net;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Abblix.Jwt;
using Abblix.SecurityEvents.Abstractions;
using Abblix.SecurityEvents.BackChannelLogout;
using Abblix.SecurityEvents.Infrastructure;
using Abblix.SecurityEvents.MinimalApi;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Abblix.SecurityEvents.E2E.Tests;

// Whatever a signed logout token holds, the receiver answers it: Back-Channel Logout 1.0 section 2.6 has a token that
// fails validation answered with 400.
public sealed class LogoutTokenValuesTests
{
    private const string Route = "/backchannel-logout";
    private const string Issuer = "https://op.example.com";
    private const string Audience = "client-1";
    private const string LogoutEvent = LogoutTokenClaims.BackChannelLogoutEvent;

    private readonly RsaJsonWebKey _key =
        JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256);

    [Theory]
    [InlineData(JwtClaimTypes.ExpiresAt, "\"abc\"", HttpStatusCode.BadRequest)]
    [InlineData(JwtClaimTypes.ExpiresAt, "{}", HttpStatusCode.BadRequest)]
    [InlineData(JwtClaimTypes.ExpiresAt, "1e300", HttpStatusCode.BadRequest)]
    [InlineData(JwtClaimTypes.ExpiresAt, "253402300799", HttpStatusCode.BadRequest)]
    [InlineData(IanaClaimTypes.Events, $$$"""{"{{{LogoutEvent}}}":{},"":{}}""", HttpStatusCode.BadRequest)]
    [InlineData(JwtClaimTypes.ExpiresAt, "4102444800", HttpStatusCode.OK)]
    public async Task ASignedLogoutToken_IsAnswered(string claim, string value, HttpStatusCode expected)
    {
        await using var host = await StartAsync();

        using var response = await host.GetTestClient().PostAsync(
            Route,
            new FormUrlEncodedContent([new KeyValuePair<string, string>("logout_token", Token(claim, value))]),
            TestContext.Current.CancellationToken);

        Assert.Equal(expected, response.StatusCode);
        if (expected == HttpStatusCode.BadRequest)
        {
            var body = JsonNode.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))!;
            Assert.Equal(
                BackChannelLogoutError.InvalidRequest,
                body[BackChannelLogoutError.ParameterNames.Error]!.GetValue<string>());
        }
    }

    [SuppressMessage("Security", "S5542:Encryption algorithms should be used with secure mode and padding scheme",
        Justification = "A signature, not encryption: RS256 is RSASSA-PKCS1-v1_5 by RFC 7518 Section 3.3.")]
    private string Token(string claim, string value)
    {
        var claims = new JsonObject
        {
            [JwtClaimTypes.Issuer] = Issuer,
            [JwtClaimTypes.Audience] = Audience,
            [JwtClaimTypes.Subject] = "user-1",
            [JwtClaimTypes.IssuedAt] = TimeProvider.System.GetUtcNow().ToUnixTimeSeconds(),
            [JwtClaimTypes.ExpiresAt] = 4102444800,
            [IanaClaimTypes.Jti] = "jti-1",
            [IanaClaimTypes.Events] = new JsonObject { [LogoutEvent] = new JsonObject() },
        };
        claims[claim] = JsonNode.Parse(value);

        var signed = $"{Encoded("""{"alg":"RS256"}""")}.{Encoded(claims.ToJsonString())}";
        using var rsa = _key.ToRsa();
        var signature = rsa.SignData(
            Encoding.ASCII.GetBytes(signed), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return $"{signed}.{Base64Url.EncodeToString(signature)}";
    }

    private static string Encoded(string json) => Base64Url.EncodeToString(Encoding.UTF8.GetBytes(json));

    private async Task<WebApplication> StartAsync()
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.WebHost.UseTestServer();
        builder.Services.AddSingleton<IIssuerKeyResolver>(new OneKey(_key));
        builder.Services.AddSingleton<ILogoutNotificationSink, NoSessions>();
        builder.Services.AddDistributedMemoryCache();
        builder.Services.AddSecurityEvents();
        builder.Services.AddBackChannelLogoutReceiver(new BackChannelLogoutValidationOptions
        {
            ExpectedAudience = Audience,
            ExpectedIssuers = [Issuer],
        });

        var host = builder.Build();
        host.MapBackChannelLogoutEndpoint(Route);
        await host.StartAsync(TestContext.Current.CancellationToken);
        return host;
    }

    private sealed class OneKey(JsonWebKey key) : IIssuerKeyResolver
    {
        public async IAsyncEnumerable<JsonWebKey> ResolveSigningKeysAsync(
            string issuer, string? keyId = null, [EnumeratorCancellation] CancellationToken cancellationToken = default)
        {
            await Task.Yield();
            yield return key;
        }
    }

    private sealed class NoSessions : ILogoutNotificationSink
    {
        public Task<string?> ConsumeAsync(LogoutNotification notification, CancellationToken cancellationToken = default)
            => Task.FromResult<string?>(null);
    }
}
