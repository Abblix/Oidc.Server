// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Net;
using System.Threading.Tasks;
using Abblix.Oidc.Server.AspNetCore.MultiTenancy;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Xunit;


namespace Abblix.Oidc.Server.AspNetCore.UnitTests.MultiTenancy;

// A web application routes at the front of the pipeline, matching the full path before resolution moves the
// issuer's path into the path base; only a running application shows that.
public class TenantRoutingTests
{
    [Fact]
    public async Task ATenantUnderAPath_ReachesTheEndpoint_WithThatPathInThePathBase()
    {
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Services.AddServerStorage().ServeTenants(options => options.Tenants.Add(
            new TenantDefinition { Id = "globex", Issuer = new Uri("https://auth.example.com/tenants/globex") }));

        await using var app = builder.Build();
        app.UseMultiTenancy();
        app.MapGet("/connect/probe", (HttpContext context) =>
            $"{context.Request.PathBase}|{context.Features.Get<TenantContext>()?.Tenant.Id}");
        await app.StartAsync(TestContext.Current.CancellationToken);

        using var client = app.GetTestClient();
        client.BaseAddress = new Uri("https://auth.example.com");
        var response = await client.GetAsync("/tenants/globex/connect/probe", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("/tenants/globex|globex", await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
    }

    // Resolution after the host's own routing comes too late: a route is already matched on the full path.
    [Fact]
    public void UseMultiTenancy_AfterTheHostsOwnRouting_IsRefused()
    {
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Services.AddServerStorage().ServeTenants(options => options.Tenants.Add(
            new TenantDefinition { Id = "globex", Issuer = new Uri("https://auth.example.com/tenants/globex") }));
        var app = builder.Build();
        app.UseRouting();

        var refusal = Assert.Throws<InvalidOperationException>(() => app.UseMultiTenancy());
        Assert.Contains("before UseRouting()", refusal.Message, StringComparison.Ordinal);
    }
}
