// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Text;
using System.Text.Json.Nodes;
using Abblix.AuthZen.Server;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Xunit;
using Xunit.Sdk;

namespace Abblix.AuthZen.UnitTests.Conformance;

public sealed class DecisionPointConformanceTests
{
    private const string Identifier = "https://pdp.example.com";

    public static TheoryData<string, string> Checks()
    {
        var checks = new TheoryData<string, string>();
        foreach (var name in DecisionPointChecks.All.Keys)
        {
            checks.Add(name, Identifier);
            checks.Add(name, Identifier + "/unit 1/a".Replace(" ", "%20", StringComparison.Ordinal));
        }

        return checks;
    }

    [Theory]
    [MemberData(nameof(Checks))]
    public async Task OurServer_Conforms(string check, string identifier)
    {
        using var host = await StartAsync(identifier, sabotage: null);

        await DecisionPointChecks.All[check](new DecisionPointChecks(host.GetTestClient(), identifier));
    }

    // A check that passes on a broken server proves nothing about ours.
    [Theory]
    [InlineData("7.2 decisions come in request order", "order")]
    [InlineData("10.1.1 a missing required attribute is a 400", "missing")]
    [InlineData("10.1.3 the request identifier is echoed", "echo")]
    [InlineData("9.1.1, 9.2.3 metadata names this decision point over https", "metadata")]
    [InlineData("8.2 a changed request is refused mid-pagination", "page")]
    public async Task BrokenServer_IsCaught(string check, string sabotage)
    {
        using var host = await StartAsync(Identifier, sabotage);

        await Assert.ThrowsAnyAsync<XunitException>(
            () => DecisionPointChecks.All[check](new DecisionPointChecks(host.GetTestClient(), Identifier)));
    }

    private static Task<IHost> StartAsync(string identifier, string? sabotage)
        => new HostBuilder()
            .ConfigureWebHost(web => web
                .UseTestServer()
                .ConfigureServices(services =>
                {
                    services.AddRouting();
                    services.AddAuthZen<ReferencePolicy>().Configure(options => options.PolicyDecisionPoint = identifier);
                    services.AddAuthZenSubjectSearch<ReferencePolicy>();
                    services.AddAuthZenResourceSearch<ReferencePolicy>();
                    services.AddAuthZenActionSearch<ReferencePolicy>();
                })
                .Configure(app =>
                {
                    if (sabotage is not null)
                        app.Use((context, next) => SabotageAsync(context, next, sabotage));

                    app.UseAuthZenRequestId();
                    app.UseExceptionHandler(failure => failure.Run(context => context.Response.WriteAsync("Failed.")));
                    app.UseRouting();
                    app.UseEndpoints(endpoints =>
                    {
                        endpoints.MapGroup(Uri.UnescapeDataString(new Uri(identifier).AbsolutePath).TrimEnd('/'))
                            .MapAuthZenEndpoints();
                        endpoints.MapAuthZenMetadata();
                    });
                }))
            .StartAsync(TestContext.Current.CancellationToken);

    private static async Task SabotageAsync(HttpContext context, RequestDelegate next, string sabotage)
    {
        var answered = context.Response.Body;
        using var captured = new MemoryStream();
        context.Response.Body = captured;
        if (sabotage == "echo")
            context.Request.Headers["X-Request-ID"] = "another";

        await next(context);
        context.Response.Body = answered;

        var body = Encoding.UTF8.GetString(captured.ToArray());
        switch (sabotage)
        {
            case "missing" or "page" when context.Response.StatusCode == StatusCodes.Status400BadRequest:
                context.Response.StatusCode = StatusCodes.Status200OK;
                body = """{"decision": false}""";
                break;
            case "order" when JsonNode.Parse(body) is JsonObject answer && answer["evaluations"] is JsonArray decisions:
                answer["evaluations"] = new JsonArray([.. decisions.Reverse().Select(one => one!.DeepClone())]);
                body = answer.ToJsonString();
                break;
            case "metadata":
                body = body.Replace(Identifier, "https://another.example.com", StringComparison.Ordinal);
                break;
            default:
                // An answer this sabotage has nothing to spoil in.
                break;
        }

        context.Response.ContentLength = null;
        await context.Response.WriteAsync(body, TestContext.Current.CancellationToken);
    }
}
