// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Net;
using Abblix.AuthZen.Client;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Xunit;

namespace Abblix.AuthZen.UnitTests;

// Judged over real connections: redirects, cookies and proxies are the primary handler's work.
public sealed class AuthZenTransportGuardTests
{
    private const string Metadata = "/.well-known/authzen-configuration";
    private const string Elsewhere = "/elsewhere";
    private const string Permitted = """{"decision": true}""";

    // An address nothing listens at.
    private const string Unanswered = "http://127.0.0.1:1";

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task RedirectedMetadataRequest_IsUndiscovered_AndNotFollowed()
    {
        var followed = 0;
        await using var app = await Start(context =>
        {
            if (context.Request.Path == Metadata)
            {
                context.Response.Redirect(Elsewhere);
                return Task.CompletedTask;
            }

            followed++;
            return context.Response.WriteAsync(MetadataOf(context), context.RequestAborted);
        });
        await using var provider = Discovering(app.Urls.First()).BuildServiceProvider();

        var outcome = await provider.GetRequiredService<IAuthZenClient>().EvaluateAsync(
            new AccessEvaluationRequest(), cancellationToken: Cancellation);

        Assert.IsType<AuthZenUndiscovered>(outcome.Value);
        Assert.Equal(0, followed);
    }

    [Fact]
    public async Task CookieOfOneAnswer_IsNotSentWithTheNextRequest()
    {
        var cookies = new List<(string Path, string Cookie)>();
        await using var app = await Start(context =>
        {
            cookies.Add((context.Request.Path, context.Request.Headers.Cookie.ToString()));
            context.Response.Cookies.Append("session", "of-the-first-caller");
            context.Response.ContentType = "application/json";
            return context.Response.WriteAsync(context.Request.Path == Metadata ? MetadataOf(context) : Permitted, context.RequestAborted);
        });
        var services = Discovering(app.Urls.First(), options => options.MetadataLifetime = TimeSpan.Zero);
        await using var provider = services.BuildServiceProvider();
        var client = provider.GetRequiredService<IAuthZenClient>();

        await client.EvaluateAsync(new AccessEvaluationRequest(), cancellationToken: Cancellation);
        await client.EvaluateAsync(new AccessEvaluationRequest(), cancellationToken: Cancellation);

        Assert.Equal(4, cookies.Count);
        Assert.All(cookies, one => Assert.Empty(one.Cookie));
    }

    public enum ProxySetting
    {
        BeforeTheRegistration,
        AfterTheRegistration,
        ForEveryClient,
    }

    // The server below is the proxy; the decision point behind it answers nowhere else.
    [Theory]
    [InlineData(ProxySetting.BeforeTheRegistration)]
    [InlineData(ProxySetting.AfterTheRegistration)]
    [InlineData(ProxySetting.ForEveryClient)]
    public async Task ProxyOfTheHost_IsKept_WithRedirectsOff(ProxySetting setting)
    {
        var followed = 0;
        await using var app = await Start(context =>
        {
            if (context.Request.Path == Elsewhere)
                followed++;
            else
                context.Response.Redirect(Unanswered + Elsewhere);

            return Task.CompletedTask;
        });
        var proxy = new ProxyForEveryAddress(new Uri(app.Urls.First()));
        void UseProxy(IHttpClientBuilder clients) => clients.UseSocketsHttpHandler((handler, _) => handler.Proxy = proxy);

        var services = new ServiceCollection();
        if (setting == ProxySetting.BeforeTheRegistration)
            UseProxy(services.AddHttpClient(AuthZenDecisionTransport.HttpClientName));
        var client = services.AddAuthZenClient(options =>
        {
            options.Endpoints = AuthZenEndpoints.AtDefaultPaths(new Uri(Unanswered));
            options.AllowHttp = true;
        });
        if (setting == ProxySetting.AfterTheRegistration)
            UseProxy(client);
        if (setting == ProxySetting.ForEveryClient)
            services.ConfigureHttpClientDefaults(UseProxy);
        await using var provider = services.BuildServiceProvider();

        var outcome = await provider.GetRequiredService<IAuthZenClient>().EvaluateAsync(
            new AccessEvaluationRequest(), cancellationToken: Cancellation);

        Assert.Equal(HttpStatusCode.Found, Assert.IsType<AuthZenRefused>(outcome.Value).StatusCode);
        Assert.Equal(0, followed);
    }

    [Fact]
    public async Task SecondUnnamedRegistration_IsRefused()
    {
        var services = new ServiceCollection();
        services.AddAuthZenClient(options => options.PolicyDecisionPoint = "https://first.example.com");

        var refusal = Assert.Throws<InvalidOperationException>(
            () => services.AddAuthZenClient(options => options.PolicyDecisionPoint = "https://second.example.com"));

        Assert.Contains("unnamed", refusal.Message);
    }

    // Neither a client of the host's own nor settings of the HTTP clients made before are a registration.
    [Fact]
    public void WhatTheHostRegisteredBefore_IsNoSecondRegistration()
    {
        var services = new ServiceCollection();
        services.AddSingleton<IAuthZenClient>(_ => null!);
        services.AddHttpClient(AuthZenDecisionTransport.HttpClientName);
        services.AddHttpClient(AuthZenMetadataTransport.HttpClientName);

        services.AddAuthZenClient(options => options.PolicyDecisionPoint = "https://pdp.example.com");

        Assert.Single(services, descriptor => descriptor.ServiceType == typeof(IAuthZenClient));
    }

    [Theory]
    [InlineData(uint.MaxValue - 1d, true)]
    [InlineData(uint.MaxValue, false)]
    [InlineData(-1d, false)]
    public async Task Timeout_IsOneATimerCanWait(double milliseconds, bool admitted)
    {
        var services = new ServiceCollection();
        services.AddAuthZenClient(options =>
        {
            options.PolicyDecisionPoint = "https://pdp.example.com";
            options.Timeout = TimeSpan.FromMilliseconds(milliseconds);
        });
        await using var provider = services.BuildServiceProvider();
        var validator = provider.GetRequiredService<IAsyncStartupValidator>();

        if (admitted)
        {
            await validator.ValidateAsync(Cancellation);
            using var expiry = new CancellationTokenSource(TimeSpan.FromMilliseconds(milliseconds), TimeProvider.System);
        }
        else
        {
            await Assert.ThrowsAsync<OptionsValidationException>(() => validator.ValidateAsync(Cancellation));
        }
    }

    // WebProxy never takes a loopback address, so the decision point's would go past it.
    private sealed class ProxyForEveryAddress(Uri proxy) : IWebProxy
    {
        public ICredentials? Credentials { get; set; }

        public Uri GetProxy(Uri destination) => proxy;

        public bool IsBypassed(Uri host) => false;
    }

    private static ServiceCollection Discovering(string identifier, Action<AuthZenClientOptions>? configure = null)
    {
        var services = new ServiceCollection();
        services.AddAuthZenClient(options =>
        {
            options.PolicyDecisionPoint = identifier;
            options.AllowHttp = true;
            configure?.Invoke(options);
        });
        return services;
    }

    private static string MetadataOf(HttpContext context)
    {
        var identifier = $"{context.Request.Scheme}://{context.Request.Host}";
        return $$"""
            {"policy_decision_point": "{{identifier}}", "access_evaluation_endpoint": "{{identifier}}/access/v1/evaluation"}
            """;
    }

    private static async Task<WebApplication> Start(RequestDelegate answer)
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        var app = builder.Build();
        app.Run(answer);
        await app.StartAsync(Cancellation);
        return app;
    }
}
