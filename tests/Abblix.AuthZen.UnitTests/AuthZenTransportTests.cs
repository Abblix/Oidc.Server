// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using Abblix.AuthZen.Client;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Http;
using Microsoft.Extensions.Options;
using Xunit;

namespace Abblix.AuthZen.UnitTests;

public sealed class AuthZenTransportTests
{
    private const string Identifier = "https://pdp.example.com";

    // What a host chains under a published name has to run when the client calls, and on that client only.
    [Fact]
    public async Task HandlerAddedByPublishedName_RunsOnItsOwnClientOnly()
    {
        var server = new ScriptedDecisionPoint()
            .Answers($$"""
                {"policy_decision_point": "{{Identifier}}", "access_evaluation_endpoint": "{{Identifier}}/access/v1/evaluation"}
                """)
            .Answers("""{"decision": true}""");
        var seen = new List<(string Transport, string Path)>();

        var services = new ServiceCollection();
        services.AddHttpClient(AuthZenDecisionTransport.HttpClientName)
            .AddHttpMessageHandler(() => new Seen(AuthZenDecisionTransport.HttpClientName, seen));
        services.AddHttpClient(AuthZenMetadataTransport.HttpClientName)
            .AddHttpMessageHandler(() => new Seen(AuthZenMetadataTransport.HttpClientName, seen));
        services.AddAuthZenClient(options => options.PolicyDecisionPoint = Identifier)
            .ConfigurePrimaryHttpMessageHandler(() => server);
        services.AddHttpClient(AuthZenMetadataTransport.HttpClientName).ConfigurePrimaryHttpMessageHandler(() => server);
        await using var provider = services.BuildServiceProvider();

        await provider.GetRequiredService<IAuthZenClient>().EvaluateAsync(
            new AccessEvaluationRequest(), cancellationToken: TestContext.Current.CancellationToken);

        Assert.Equal(
            [
                (AuthZenMetadataTransport.HttpClientName, "/.well-known/authzen-configuration"),
                (AuthZenDecisionTransport.HttpClientName, "/access/v1/evaluation"),
            ],
            seen);
    }

    // The client is transient, so rotation is what picks up a renewed certificate or credential handler of the host's.
    [Fact]
    public async Task DecisionClientHandlers_AreBuiltAgain()
    {
        var services = new ServiceCollection();
        services.AddAuthZenClient(options => options.PolicyDecisionPoint = Identifier);
        await using var provider = services.BuildServiceProvider();

        var lifetime = provider.GetRequiredService<IOptionsMonitor<HttpClientFactoryOptions>>()
            .Get(AuthZenDecisionTransport.HttpClientName)
            .HandlerLifetime;

        Assert.NotEqual(Timeout.InfiniteTimeSpan, lifetime);
    }

    private sealed class Seen(string transport, List<(string Transport, string Path)> seen) : DelegatingHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken cancellationToken)
        {
            seen.Add((transport, request.RequestUri!.AbsolutePath));
            return base.SendAsync(request, cancellationToken);
        }
    }
}
