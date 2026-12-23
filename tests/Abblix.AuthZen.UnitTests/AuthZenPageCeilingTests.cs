// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using Abblix.AuthZen.Server;
using Abblix.AuthZen.UnitTests.Conformance;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Xunit;

namespace Abblix.AuthZen.UnitTests;

// The reference policy finds two documents Alice reads.
public sealed class AuthZenPageCeilingTests
{
    private const string Question = """
        "subject": {"type": "user", "id": "alice@example.com"}, "action": {"name": "can_read"},
        "resource": {"type": "document"}
        """;

    // The first request, and the same one again as it said of its page before, with the token added.
    [Theory]
    [InlineData("", """, "page": {"token": "TOKEN"}""")]
    [InlineData(""", "page": {}""", """, "page": {"token": "TOKEN"}""")]
    [InlineData(""", "page": {"limit": 10}""", """, "page": {"limit": 10, "token": "TOKEN"}""")]
    [InlineData(""", "page": {"properties": {"sort": "name"}}""", """, "page": {"properties": {"sort": "name"}, "token": "TOKEN"}""")]
    public async Task LongerAnswer_IsCutWithAToken_WhetherOrNotPagesWereAskedFor(string first, string next)
    {
        using var host = await StartAsync(ceiling: 1);

        var start = await SearchAsync(host, $"{{{Question}{first}}}");
        Assert.Single(start["results"]!.AsArray());
        Assert.Equal(1, start["page"]!["count"]!.GetValue<long>());
        Assert.Equal(2, start["page"]!["total"]!.GetValue<long>());
        var token = start["page"]!["next_token"]!.GetValue<string>();
        Assert.NotEmpty(token);

        var end = await SearchAsync(
            host, $"{{{Question}{next.Replace("TOKEN", token, StringComparison.Ordinal)}}}");

        Assert.Equal("2", Assert.Single(end["results"]!.AsArray())!["id"]!.GetValue<string>());
        Assert.Empty(end["page"]!["next_token"]!.GetValue<string>());
    }

    [Fact]
    public async Task AnswerThatFits_HasNoPage_WhenNoneWasAsked()
    {
        using var host = await StartAsync(ceiling: 2);

        var answer = await SearchAsync(host, $"{{{Question}}}");

        Assert.Equal(2, answer["results"]!.AsArray().Count);
        Assert.False(answer.ContainsKey("page"));
    }

    [Fact]
    public async Task LimitOfZero_StaysZero()
    {
        using var host = await StartAsync(ceiling: 1);

        var answer = await SearchAsync(host, $$$"""{{{{Question}}}, "page": {"limit": 0}}""");

        Assert.Empty(answer["results"]!.AsArray());
    }

    // The token is not signed, so the ceiling holds on the way back as well.
    [Fact]
    public async Task TokenNamingALongerPage_IsCutToTheCeiling()
    {
        using var host = await StartAsync(ceiling: 1);
        var token = (await SearchAsync(host, $"{{{Question}}}"))["page"]!["next_token"]!.GetValue<string>();
        var forged = $"0.100.{token.Split('.')[2]}";

        var answer = await SearchAsync(host, $$$"""{{{{Question}}}, "page": {"token": "{{{forged}}}"}}""");

        Assert.Single(answer["results"]!.AsArray());
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    public async Task CeilingOfNothing_IsRefusedAtStart(int ceiling)
    {
        var failure = await Assert.ThrowsAsync<OptionsValidationException>(() => StartAsync(ceiling));

        Assert.Equal(typeof(AuthZenServerOptions), failure.OptionsType);
    }

    private static Task<IHost> StartAsync(int ceiling)
        => new HostBuilder()
            .ConfigureWebHost(web => web
                .UseTestServer()
                .ConfigureServices(services =>
                {
                    services.AddRouting();
                    services.AddAuthZen<ReferencePolicy>().Configure(options =>
                    {
                        options.PolicyDecisionPoint = "https://pdp.example.com";
                        options.MaxPageSize = ceiling;
                    });
                    services.AddAuthZenResourceSearch<ReferencePolicy>();
                })
                .Configure(app =>
                {
                    app.UseRouting();
                    app.UseEndpoints(endpoints => endpoints.MapAuthZenEndpoints());
                }))
            .StartAsync(TestContext.Current.CancellationToken);

    private static async Task<JsonObject> SearchAsync(IHost host, string body)
    {
        using var content = new StringContent(body, Encoding.UTF8, "application/json");
        using var response = await host.GetTestClient().PostAsync(
            AuthZenPaths.SearchResource, content, TestContext.Current.CancellationToken);

        var answer = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.True(response.StatusCode == HttpStatusCode.OK, $"{(int)response.StatusCode}: {answer} to {body}");
        return Assert.IsType<JsonObject>(JsonNode.Parse(answer));
    }
}
