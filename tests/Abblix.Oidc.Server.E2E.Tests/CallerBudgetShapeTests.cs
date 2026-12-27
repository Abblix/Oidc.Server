// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using System.Net.Http.Json;
using System.Threading.RateLimiting;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.Model;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.RateLimiting;
using Abblix.Oidc.Server.Model;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Abblix.Oidc.Server.E2E.Tests;

// Compiled into both adapter suites, so their answers cannot drift apart.
// The budget is charged before the token is read, so the posted token need not be a real one.
public sealed class CallerBudgetShapeTests
{
    private const int OneRequest = 1;

    // Long enough that the budget cannot replenish between the two requests of a test
    private static readonly TimeSpan LongerThanAnyTest = TimeSpan.FromMinutes(5);

    // Well past one, so answering every request shows the caller was never counted.
    private const int RequestsWellPastABudgetOfOne = 5;

    // The test server sets no source address, and a public client is charged nothing without one.
    private static HttpClient ClientWhoseBudgetIsOneRequest(
        TestFactory factory,
        string limiterKey,
        bool seesTheSource = false)
        => factory
            .WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
            {
                if (seesTheSource)
                {
                    services.AddSingleton<IStartupFilter>(new GiveEveryRequestASource(SomeSource));
                }

                services.AddKeyedTransient(
                    TenantServiceKeys.PerTenant(limiterKey),
                    (_, _) => PartitionedRateLimiter.Create<(string ClientId, string? Source), (string, string?)>(
                        caller => RateLimitPartition.GetFixedWindowLimiter(
                            caller,
                            _ => new FixedWindowRateLimiterOptions
                            {
                                PermitLimit = OneRequest,
                                Window = LongerThanAnyTest,
                                QueueLimit = 0,
                                AutoReplenishment = true,
                            })));
            }))
            .CreateClient(new WebApplicationFactoryClientOptions
            {
                AllowAutoRedirect = false,
                BaseAddress = TestServerAddress.BaseAddress,
            });

    [Fact]
    public async Task AnIntrospectionCallerOverItsBudgetAnswers429WithRetryAfter()
    {
        using var factory = new TestFactory();
        using var client = ClientWhoseBudgetIsOneRequest(factory, CallerRateLimiters.Introspection);
        var discovery = await FetchDiscoveryAsync(client);
        Assert.NotNull(discovery.IntrospectionEndpoint);

        using var answered = await IntrospectAsync(client, discovery.IntrospectionEndpoint);
        using var refused = await IntrospectAsync(client, discovery.IntrospectionEndpoint);

        Assert.Equal(HttpStatusCode.OK, answered.StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, refused.StatusCode);
        Assert.NotNull(refused.Headers.RetryAfter?.Delta);
    }

    [Fact]
    public async Task ARevocationCallerOverItsBudgetAnswers429WithRetryAfter()
    {
        using var factory = new TestFactory();
        using var client = ClientWhoseBudgetIsOneRequest(factory, CallerRateLimiters.Revocation);
        var discovery = await FetchDiscoveryAsync(client);
        Assert.NotNull(discovery.RevocationEndpoint);

        using var answered = await RevokeAsync(client, discovery.RevocationEndpoint);
        using var refused = await RevokeAsync(client, discovery.RevocationEndpoint);

        Assert.Equal(HttpStatusCode.OK, answered.StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, refused.StatusCode);
        Assert.NotNull(refused.Headers.RetryAfter?.Delta);
    }

    [Fact]
    public async Task AClientOutOfIntrospectionBudgetCanStillRevoke()
    {
        using var factory = new TestFactory();
        using var client = ClientWhoseBudgetIsOneRequest(factory, CallerRateLimiters.Introspection);
        var discovery = await FetchDiscoveryAsync(client);
        Assert.NotNull(discovery.IntrospectionEndpoint);
        Assert.NotNull(discovery.RevocationEndpoint);

        await IntrospectAsync(client, discovery.IntrospectionEndpoint);
        using var introspection = await IntrospectAsync(client, discovery.IntrospectionEndpoint);
        using var revocation = await RevokeAsync(client, discovery.RevocationEndpoint);

        Assert.Equal(HttpStatusCode.TooManyRequests, introspection.StatusCode);
        Assert.Equal(HttpStatusCode.OK, revocation.StatusCode);
    }

    // Anyone can send a request under a public client's id, so its budget is named by id and address.
    [Fact]
    public async Task APublicClientFloodingFromOneSourceIsRefusedThere()
    {
        using var factory = new TestFactory();
        using var client = ClientWhoseBudgetIsOneRequest(
            factory,
            CallerRateLimiters.Revocation,
            seesTheSource: true);

        var discovery = await FetchDiscoveryAsync(client);
        Assert.NotNull(discovery.RevocationEndpoint);

        using var answered = await RevokeAsPublicClientAsync(client, discovery.RevocationEndpoint);
        using var refused = await RevokeAsPublicClientAsync(client, discovery.RevocationEndpoint);

        Assert.Equal(HttpStatusCode.OK, answered.StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, refused.StatusCode);
        Assert.NotNull(refused.Headers.RetryAfter?.Delta);
        await AssertNoBodyAsync(refused);
    }

    // With no source address only the id is left, which a stranger can copy, so nothing is charged.
    [Fact]
    public async Task APublicClientIsAnsweredWhenNoSourceCanBeNamed()
    {
        using var factory = new TestFactory();
        using var client = ClientWhoseBudgetIsOneRequest(factory, CallerRateLimiters.Revocation);
        var discovery = await FetchDiscoveryAsync(client);
        Assert.NotNull(discovery.RevocationEndpoint);

        for (var attempt = 0; attempt < RequestsWellPastABudgetOfOne; attempt++)
        {
            using var response = await RevokeAsPublicClientAsync(client, discovery.RevocationEndpoint);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        }
    }

    private static Task<HttpResponseMessage> RevokeAsPublicClientAsync(HttpClient client, Uri endpoint)
        => PostTokenAsync(
            client,
            endpoint,
            RevocationRequest.Parameters.Token,
            TestConstants.DPoPPublicClientId,
            clientSecret: null);

    // MVC, unlike Minimal API, can replace a plain status result on an API controller
    // with a synthesized problem document, so the empty body is asserted.
    private static async Task AssertNoBodyAsync(HttpResponseMessage response)
    {
        var body = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.Equal(string.Empty, body);
    }

    [Fact]
    public async Task ASourceWhoseCredentialsKeepFailingStopsBeingAuthenticated()
    {
        using var factory = new TestFactory();
        using var client = ClientWhoseSourceMayFailOnce(factory);
        var discovery = await FetchDiscoveryAsync(client);
        Assert.NotNull(discovery.IntrospectionEndpoint);

        using var first = await PostWrongSecretAsync(
            client, discovery.IntrospectionEndpoint, IntrospectionRequest.Parameters.Token, "not-a-token");
        using var second = await PostWrongSecretAsync(
            client, discovery.IntrospectionEndpoint, IntrospectionRequest.Parameters.Token, "not-a-token");

        Assert.Equal(HttpStatusCode.Unauthorized, first.StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, second.StatusCode);

        // And it is told when to come back, which is the whole difference between a refusal it can act on and
        // one that leaves it retrying immediately into the same wall.
        Assert.NotNull(second.Headers.RetryAfter?.Delta);
    }

    // The budget sits around client authentication, so no endpoint has to ask for it.
    [Fact]
    public async Task ASourceWhoseCredentialsKeepFailingIsRefusedAtTheTokenEndpointToo()
    {
        using var factory = new TestFactory();
        using var client = ClientWhoseSourceMayFailOnce(factory);
        var discovery = await FetchDiscoveryAsync(client);
        Assert.NotNull(discovery.TokenEndpoint);

        using var first = await PostWrongSecretAsync(
            client, discovery.TokenEndpoint, TokenRequest.Parameters.GrantType, GrantTypes.ClientCredentials);
        using var second = await PostWrongSecretAsync(
            client, discovery.TokenEndpoint, TokenRequest.Parameters.GrantType, GrantTypes.ClientCredentials);

        // OAuth 2.1 section 3.2.4: a client authenticating without HTTP Basic, and not registered for it, is owed no
        // challenge, so the endpoint answers invalid_client with its own status
        Assert.Equal(HttpStatusCode.BadRequest, first.StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, second.StatusCode);
        Assert.NotNull(second.Headers.RetryAfter?.Delta);
        await AssertNoBodyAsync(second);
    }

    // From the range RFC 5737 sets aside for documentation, so it can never be a real one.
    private static readonly IPAddress SomeSource = IPAddress.Parse("203.0.113.7");

    // The test server leaves no source address, and a budget nobody can be charged to refuses nothing.
    private static HttpClient ClientWhoseSourceMayFailOnce(TestFactory factory)
        => factory
            .WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
            {
                services.AddSingleton<IStartupFilter>(new GiveEveryRequestASource(SomeSource));
                services.AddKeyedTransient(
                    TenantServiceKeys.PerTenant(CallerRateLimiters.AuthenticationFailures),
                    (_, _) => PartitionedRateLimiter.Create<string, string>(
                        source => RateLimitPartition.GetFixedWindowLimiter(
                            source,
                            _ => new FixedWindowRateLimiterOptions
                            {
                                PermitLimit = OneRequest,
                                Window = LongerThanAnyTest,
                                QueueLimit = 0,
                                AutoReplenishment = true,
                            })));
            }))
            .CreateClient(new WebApplicationFactoryClientOptions
            {
                AllowAutoRedirect = false,
                BaseAddress = TestServerAddress.BaseAddress,
            });

    private static Task<HttpResponseMessage> PostWrongSecretAsync(
        HttpClient client, Uri endpoint, string parameter, string value)
        => client.PostAsync(
            endpoint,
            new FormUrlEncodedContent(new Dictionary<string, string>
            {
                [ClientRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
                [ClientRequest.Parameters.ClientSecret] = "not-the-secret",
                [parameter] = value,
            }),
            TestContext.Current.CancellationToken);

    private sealed class GiveEveryRequestASource(IPAddress source) : IStartupFilter
    {
        public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next)
            => builder =>
            {
                builder.Use(async (context, proceed) =>
                {
                    context.Connection.RemoteIpAddress = source;
                    await proceed();
                });

                next(builder);
            };
    }

    private static async Task<DiscoveryDocument> FetchDiscoveryAsync(HttpClient client)
    {
        var document = await client.GetFromJsonAsync<DiscoveryDocument>(
            "/.well-known/openid-configuration",
            TestContext.Current.CancellationToken);

        Assert.NotNull(document);
        return document;
    }

    private static Task<HttpResponseMessage> IntrospectAsync(HttpClient client, Uri endpoint)
        => PostTokenAsync(client, endpoint, IntrospectionRequest.Parameters.Token);

    private static Task<HttpResponseMessage> RevokeAsync(HttpClient client, Uri endpoint)
        => PostTokenAsync(client, endpoint, RevocationRequest.Parameters.Token);

    // Each endpoint names its token parameter in its own contract, so the caller supplies the name.
    private static Task<HttpResponseMessage> PostTokenAsync(
        HttpClient client,
        Uri endpoint,
        string tokenParameterName,
        string clientId = TestConstants.ConfidentialClientId,
        string? clientSecret = TestConstants.ConfidentialClientSecret)
    {
        var form = new Dictionary<string, string>
        {
            [ClientRequest.Parameters.ClientId] = clientId,
            [tokenParameterName] = "not-a-token",
        };

        if (clientSecret is not null)
            form[ClientRequest.Parameters.ClientSecret] = clientSecret;

        return client.PostAsync(
            endpoint,
            new FormUrlEncodedContent(form),
            TestContext.Current.CancellationToken);
    }
}
