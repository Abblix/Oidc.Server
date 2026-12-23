// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Net;
using System.Net.Http.Headers;
using System.Text;
using Abblix.AuthZen.Client;
using Abblix.Jwt;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Xunit;

namespace Abblix.AuthZen.UnitTests;

public sealed class AuthZenNamedClientTests
{
    private const string Documents = "documents";
    private const string Billing = "billing";

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task TwoNames_ShareNothingOfTheirDecisionPoints()
    {
        var documents = new DecisionPoint("https://documents.example.com");
        var billing = new DecisionPoint("https://billing.example.com");
        var services = new ServiceCollection();
        Add(services, Documents, documents).AddHttpMessageHandler(() => new Stamping(Documents));
        Add(services, Billing, billing, options => options.SignedMetadata = new SignedMetadataTrust
        {
            Issuer = "https://issuer.example.com",
            Keys = [new RsaJsonWebKey()],
        });
        await using var provider = services.BuildServiceProvider();

        var first = provider.GetRequiredKeyedService<IAuthZenClient>(Documents);
        var second = provider.GetRequiredKeyedService<IAuthZenClient>(Billing);
        for (var call = 0; call < 2; call++)
        {
            Assert.IsType<AuthZenOutcome<AuthZenDecision>.Answered>(
                (await first.EvaluateAsync(SampleRequests.Evaluation, cancellationToken: Cancellation)).Value);
            // Unsigned metadata, which only this name refuses.
            Assert.IsType<AuthZenUndiscovered>((await second.EvaluateAsync(SampleRequests.Evaluation, cancellationToken: Cancellation)).Value);
        }

        Assert.Equal(
            [
                ("documents.example.com/.well-known/authzen-configuration", null, null),
                ("documents.example.com/access/v1/evaluation", Documents, null),
                ("documents.example.com/access/v1/evaluation", Documents, null),
            ],
            documents.Received);
        // A failure is not kept, so each call asks again, and nothing of the other name reaches it.
        Assert.Equal(
            [
                ("billing.example.com/.well-known/authzen-configuration", null, null),
                ("billing.example.com/.well-known/authzen-configuration", null, null),
            ],
            billing.Received);
        Assert.IsType<AuthZenMetadata>(
            (await provider.GetRequiredKeyedService<IAuthZenDiscovery>(Documents).DiscoverAsync(Cancellation)).Value);
        Assert.Null(provider.GetService<IAuthZenClient>());
        Assert.Null(provider.GetService<IAuthZenDiscovery>());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task NamedBesideUnnamed_EachAsksItsOwnDecisionPoint(bool namedFirst)
    {
        var unnamed = new DecisionPoint("https://unnamed.example.com");
        var named = new DecisionPoint("https://named.example.com");
        var services = new ServiceCollection();

        void AddUnnamed()
        {
            services.AddAuthZenClient(options => options.PolicyDecisionPoint = unnamed.Identifier)
                .ConfigurePrimaryHttpMessageHandler(() => unnamed);
            services.AddHttpClient(AuthZenMetadataTransport.HttpClientName)
                .ConfigurePrimaryHttpMessageHandler(() => unnamed);
        }

        if (!namedFirst)
            AddUnnamed();
        Add(services, Documents, named).AddHttpMessageHandler(() => new Stamping(Documents));
        if (namedFirst)
            AddUnnamed();
        await using var provider = services.BuildServiceProvider();

        await provider.GetRequiredService<IAuthZenClient>().EvaluateAsync(SampleRequests.Evaluation, Bearer("unnamed"), Cancellation);
        await provider.GetRequiredKeyedService<IAuthZenClient>(Documents)
            .EvaluateAsync(SampleRequests.Evaluation, Bearer("named"), Cancellation);

        Assert.Equal(unnamed.Identifier, provider.GetRequiredService<IOptions<AuthZenClientOptions>>()
            .Value.PolicyDecisionPoint);
        Assert.Equal(
            [
                ("unnamed.example.com/.well-known/authzen-configuration", null, null),
                ("unnamed.example.com/access/v1/evaluation", null, "Bearer unnamed"),
            ],
            unnamed.Received);
        Assert.Equal(
            [
                ("named.example.com/.well-known/authzen-configuration", null, null),
                ("named.example.com/access/v1/evaluation", Documents, "Bearer named"),
            ],
            named.Received);
    }

    [Theory]
    [InlineData(null)]
    [InlineData(Documents)]
    public async Task BothForms_KeepTheGuaranteesOfTheirHttpClients(string? name)
    {
        var services = new ServiceCollection();
        // A handler of the host's own, which keeps a connection for good until told otherwise.
        services.ConfigureHttpClientDefaults(
            clients => clients.ConfigurePrimaryHttpMessageHandler(() => new SocketsHttpHandler()));
        Register(services, name);
        var handlers = new List<SocketsHttpHandler>();
        foreach (var client in HttpClientNames(name))
            services.AddHttpClient(client).UseSocketsHttpHandler((handler, _) => handlers.Add(handler));
        await using var provider = services.BuildServiceProvider();
        var clients = provider.GetRequiredService<IHttpClientFactory>();

        Assert.All(HttpClientNames(name), one => Assert.Equal(Timeout.InfiniteTimeSpan, clients.CreateClient(one).Timeout));
        Assert.Equal(2, handlers.Count);
        Assert.All(handlers, handler =>
        {
            Assert.False(handler.AllowAutoRedirect);
            Assert.False(handler.UseCookies);
            Assert.Equal(TimeSpan.FromMinutes(2), handler.PooledConnectionLifetime);
        });
    }

    // A held client takes a new HTTP client for every request, which is how the factory's new handlers reach it.
    [Theory]
    [InlineData(null)]
    [InlineData(Documents)]
    public async Task Client_IsOneToHold_AndTakesAnHttpClientPerRequest(string? name)
    {
        var factory = new Counting(new DecisionPoint("https://pdp.example.com"));
        var services = new ServiceCollection();
        services.AddSingleton<IHttpClientFactory>(factory);
        Register(services, name);
        await using var provider = services.BuildServiceProvider();

        var client = provider.GetRequiredKeyedService<IAuthZenClient>(name);
        await client.EvaluateAsync(SampleRequests.Evaluation, cancellationToken: Cancellation);
        await client.EvaluateAsync(SampleRequests.Evaluation, cancellationToken: Cancellation);

        await using var scope = provider.CreateAsyncScope();
        Assert.Same(client, scope.ServiceProvider.GetRequiredKeyedService<IAuthZenClient>(name));
        var (decision, metadata) = (HttpClientNames(name)[0], HttpClientNames(name)[1]);
        Assert.Equal([metadata, decision, decision], factory.Created);
    }

    [Theory]
    [InlineData(null)]
    [InlineData(Documents)]
    public void SecondRegistrationOfOneName_IsRefused(string? name)
    {
        var services = new ServiceCollection();
        Register(services, name);
        var registered = services.Count;

        var refusal = Assert.Throws<InvalidOperationException>(() => Register(services, name));

        Assert.Contains(name is null ? "unnamed" : $"'{name}'", refusal.Message);
        Assert.Equal(registered, services.Count);
        Register(services, Billing);
    }

    [Fact]
    public async Task InvalidOptionsOfOneName_FailTheStart_NamingIt()
    {
        var services = new ServiceCollection();
        Register(services, Documents);
        services.AddAuthZenClient(Billing, options => options.Timeout = TimeSpan.Zero);
        await using var provider = services.BuildServiceProvider();

        var refusal = await Assert.ThrowsAsync<OptionsValidationException>(
            () => provider.GetRequiredService<IAsyncStartupValidator>().ValidateAsync(Cancellation));

        Assert.Equal(Billing, refusal.OptionsName);
        Assert.All(refusal.Failures, failure => Assert.Contains($"'{Billing}'", failure));
    }

    [Fact]
    public async Task OptionsOfAName_AreFilledFromTheContainer()
    {
        var server = new DecisionPoint("https://pdp.example.com");
        var services = new ServiceCollection();
        services.AddSingleton(server);
        services.AddAuthZenClient(Documents, _ => { }).ConfigurePrimaryHttpMessageHandler(() => server);
        services.AddHttpClient(AuthZenMetadataTransport.HttpClientNameFor(Documents))
            .ConfigurePrimaryHttpMessageHandler(() => server);
        services.AddOptions<AuthZenClientOptions>(Documents)
            .Configure<DecisionPoint>((options, found) => options.PolicyDecisionPoint = found.Identifier);
        await using var provider = services.BuildServiceProvider();

        await provider.GetRequiredService<IAsyncStartupValidator>().ValidateAsync(Cancellation);
        var outcome = await provider.GetRequiredKeyedService<IAuthZenClient>(Documents)
            .EvaluateAsync(SampleRequests.Evaluation, cancellationToken: Cancellation);

        Assert.IsType<AuthZenOutcome<AuthZenDecision>.Answered>(outcome.Value);
    }

    // A container without keyed services registers no keyed descriptor and offers no keyed resolution.
    [Fact]
    public async Task UnnamedRegistration_AsksNothingOfKeyedServices()
    {
        var services = new ServiceCollection();
        Register(services, null);
        await using var provider = services.BuildServiceProvider();
        var plain = new Unkeyed(provider);

        var own = services.Where(one => one.ServiceType.Assembly == typeof(IAuthZenClient).Assembly).ToList();

        Assert.NotEmpty(own);
        Assert.All(own, descriptor =>
        {
            Assert.False(descriptor.IsKeyedService);
            if (descriptor.ImplementationFactory is { } factory)
                Assert.NotNull(factory(plain));
        });
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public void EmptyName_IsRefused(string? name)
    {
        var services = new ServiceCollection();

        Assert.ThrowsAny<ArgumentException>(() => services.AddAuthZenClient(name!, _ => { }));
        Assert.ThrowsAny<ArgumentException>(() => AuthZenDecisionTransport.HttpClientNameFor(name!));
        Assert.ThrowsAny<ArgumentException>(() => AuthZenMetadataTransport.HttpClientNameFor(name!));
        Assert.Empty(services);
    }

    private static void Register(IServiceCollection services, string? name)
    {
        Action<AuthZenClientOptions> configure = options => options.PolicyDecisionPoint = "https://pdp.example.com";
        if (name is null)
            services.AddAuthZenClient(configure);
        else
            services.AddAuthZenClient(name, configure);
    }

    // The decision one, then the metadata one.
    private static string[] HttpClientNames(string? name) => name is null
        ? [AuthZenDecisionTransport.HttpClientName, AuthZenMetadataTransport.HttpClientName]
        : [AuthZenDecisionTransport.HttpClientNameFor(name), AuthZenMetadataTransport.HttpClientNameFor(name)];

    private static AuthZenCallOptions Bearer(string token)
        => new() { Authorization = new AuthenticationHeaderValue("Bearer", token) };

    private static IHttpClientBuilder Add(
        IServiceCollection services, string name, DecisionPoint server, Action<AuthZenClientOptions>? configure = null)
    {
        var builder = services.AddAuthZenClient(name, options =>
        {
            options.PolicyDecisionPoint = server.Identifier;
            configure?.Invoke(options);
        }).ConfigurePrimaryHttpMessageHandler(() => server);
        services.AddHttpClient(AuthZenMetadataTransport.HttpClientNameFor(name))
            .ConfigurePrimaryHttpMessageHandler(() => server);
        return builder;
    }

    private sealed class Stamping(string stamp) : DelegatingHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken cancellationToken)
        {
            request.Headers.Add("X-Stamp", stamp);
            return base.SendAsync(request, cancellationToken);
        }
    }

    private sealed class Counting(HttpMessageHandler server) : IHttpClientFactory
    {
        public List<string> Created { get; } = [];

        public HttpClient CreateClient(string name)
        {
            Created.Add(name);
            return new HttpClient(server, disposeHandler: false);
        }
    }

    private sealed class Unkeyed(IServiceProvider provider) : IServiceProvider
    {
        public object? GetService(Type serviceType) => provider.GetService(serviceType);
    }

    private sealed class DecisionPoint(string identifier) : HttpMessageHandler
    {
        public string Identifier => identifier;

        public List<(string Address, string? Stamp, string? Authorization)> Received { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Received.Add((
                request.RequestUri!.Host + request.RequestUri.AbsolutePath,
                request.Headers.TryGetValues("X-Stamp", out var stamps) ? string.Join(',', stamps) : null,
                request.Headers.Authorization?.ToString()));
            var body = request.Method == HttpMethod.Get
                ? $$"""
                    {"policy_decision_point": "{{identifier}}", "access_evaluation_endpoint": "{{identifier}}/access/v1/evaluation"}
                    """
                : """{"decision": true}""";

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(body, Encoding.UTF8, "application/json"),
            });
        }
    }
}
