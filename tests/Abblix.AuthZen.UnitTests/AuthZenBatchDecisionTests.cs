// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Net;
using System.Net.Http.Json;
using System.Text.Json.Nodes;
using Abblix.AuthZen.Server;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Xunit;

namespace Abblix.AuthZen.UnitTests;

public sealed class AuthZenBatchDecisionTests
{
    private const string Item = """
        {"subject": {"type": "user", "id": "alice"}, "action": {"name": "can_read"}, "resource": {"type": "document", "id": "1"}}
        """;

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    // The policy hands out ONE denial for every question, as one that caches or shares its decisions does.
    [Theory]
    [InlineData(null, AuthZenSemantics.DenyOnFirstDeny)]
    [InlineData("""{"code": 7}""", AuthZenSemantics.DenyOnFirstDeny)]
    [InlineData("""{"reason": "suspended"}""", "suspended")]
    public async Task StoppedBatch_NamesItsSemantic_AndLeavesThePolicysDecisionAsItWas(string? context, string reason)
    {
        var shared = new AuthZenDecision { Decision = false, Context = context is null ? null : JsonNode.Parse(context)!.AsObject() };
        using var host = await StartAsync(shared);
        using var client = host.GetTestClient();

        var batch = await PostAsync(client, AuthZenPaths.Evaluations, $$"""
            {"options": {"evaluations_semantic": "{{AuthZenSemantics.DenyOnFirstDeny}}"}, "evaluations": [{{Item}}, {{Item}}]}
            """);
        var single = await PostAsync(client, AuthZenPaths.Evaluation, Item);

        var stopping = Assert.Single(batch["evaluations"]!.AsArray())!["context"]!.AsObject();
        Assert.Equal(reason, stopping["reason"]!.GetValue<string>());
        Assert.Equal(context is null ? null : JsonNode.Parse(context)!.ToJsonString(), single["context"]?.ToJsonString());
        Assert.Equal(context is null ? null : JsonNode.Parse(context)!.ToJsonString(), shared.Context?.ToJsonString());
    }

    private static async Task<JsonNode> PostAsync(HttpClient client, string path, string body)
    {
        using var content = new StringContent(body, System.Text.Encoding.UTF8, "application/json");
        using var response = await client.PostAsync(path, content, Cancellation);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        return JsonNode.Parse(await response.Content.ReadAsStringAsync(Cancellation))!;
    }

    private static Task<IHost> StartAsync(AuthZenDecision shared)
        => new HostBuilder()
            .ConfigureWebHost(web => web
                .UseTestServer()
                .ConfigureServices(services =>
                {
                    services.AddRouting();
                    services.AddSingleton(shared);
                    services.AddAuthZen<OneDecision>()
                        .Configure(options => options.PolicyDecisionPoint = "https://pdp.example.com");
                })
                .Configure(app =>
                {
                    app.UseRouting();
                    app.UseEndpoints(endpoints => endpoints.MapAuthZenEndpoints());
                }))
            .StartAsync(Cancellation);

    private sealed class OneDecision(AuthZenDecision shared) : IPolicyDecisionPoint
    {
        public ValueTask<PdpRefusal?> ScreenAsync(AuthZenQuestion question, CancellationToken cancellationToken) => default;

        public Task<AuthZenDecision> EvaluateAsync(
            AuthZenQuestion question, ActionName action, CancellationToken cancellationToken)
            => Task.FromResult(shared);

        public Task<ActionSearchAnswer> SearchActionsAsync(AuthZenQuestion question, CancellationToken cancellationToken)
            => throw new InvalidOperationException($"{nameof(OneDecision)} is not asked for actions.");

        public ValueTask<PdpRefusal?> ScreenResourceSearchAsync(
            ResourceSearchQuestion question, CancellationToken cancellationToken)
            => throw new InvalidOperationException($"{nameof(OneDecision)} is not asked for resources.");

        public Task<ResourceSearchAnswer> SearchResourcesAsync(
            ResourceSearchQuestion question, CancellationToken cancellationToken)
            => throw new InvalidOperationException($"{nameof(OneDecision)} is not asked for resources.");
    }
}
