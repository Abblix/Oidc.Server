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
using Xunit;

namespace Abblix.AuthZen.UnitTests;

// A search is served when the host registers it, and the metadata names exactly the served ones (section 9.1.1).
public sealed class AuthZenSearchRegistrationTests
{
    private const string Subjects = """
        {"subject": {"type": "user"}, "action": {"name": "can_read"}, "resource": {"type": "document", "id": "1"}}
        """;

    private const string Resources = """
        {"subject": {"type": "user", "id": "alice@example.com"}, "action": {"name": "can_read"}, "resource": {"type": "document"}}
        """;

    private const string Actions = """
        {"subject": {"type": "user", "id": "alice@example.com"}, "resource": {"type": "document", "id": "1"}}
        """;

    [Theory]
    [InlineData(false, false, false)]
    [InlineData(true, false, false)]
    [InlineData(false, true, false)]
    [InlineData(false, false, true)]
    [InlineData(true, true, true)]
    public async Task OnlyTheRegisteredSearchesAreServedAndNamed(bool subjects, bool resources, bool actions)
    {
        using var host = await StartAsync(services =>
        {
            if (subjects)
                services.AddAuthZenSubjectSearch<ReferencePolicy>();
            if (resources)
                services.AddAuthZenResourceSearch<ReferencePolicy>();
            if (actions)
                services.AddAuthZenActionSearch<ReferencePolicy>();
        });
        using var client = host.GetTestClient();
        var metadata = Assert.IsType<JsonObject>(JsonNode.Parse(await client.GetStringAsync(
            AuthZenPaths.Metadata, TestContext.Current.CancellationToken)));

        foreach (var (served, path, member, body) in new[]
        {
            (subjects, AuthZenPaths.SearchSubject, "search_subject_endpoint", Subjects),
            (resources, AuthZenPaths.SearchResource, "search_resource_endpoint", Resources),
            (actions, AuthZenPaths.SearchAction, "search_action_endpoint", Actions),
        })
        {
            using var content = new StringContent(body, Encoding.UTF8, "application/json");
            using var response = await client.PostAsync(path, content, TestContext.Current.CancellationToken);

            Assert.Equal(served ? HttpStatusCode.OK : HttpStatusCode.NotFound, response.StatusCode);
            Assert.Equal(served, metadata.ContainsKey(member));
        }
    }

    private static Task<IHost> StartAsync(Action<IServiceCollection> register)
        => new HostBuilder()
            .ConfigureWebHost(web => web
                .UseTestServer()
                .ConfigureServices(services =>
                {
                    services.AddRouting();
                    services.AddAuthZen<ReferencePolicy>().Configure(
                        options => options.PolicyDecisionPoint = "https://pdp.example.com");
                    register(services);
                })
                .Configure(app =>
                {
                    app.UseRouting();
                    app.UseEndpoints(endpoints =>
                    {
                        endpoints.MapAuthZenEndpoints();
                        endpoints.MapAuthZenMetadata();
                    });
                }))
            .StartAsync(TestContext.Current.CancellationToken);
}
