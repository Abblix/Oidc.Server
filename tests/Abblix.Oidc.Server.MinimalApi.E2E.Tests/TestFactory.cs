// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Diagnostics.CodeAnalysis;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Tests.Shared;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Xunit;

namespace Abblix.Oidc.Server.E2E.Tests;

public class TestFactory : SharedHostFactory<Program>, IAsyncLifetime
{
    // HTTPS as the endpoints enforce TLS, on the tenant's host. Client options must take BaseAddress from
    // here: WebApplicationFactory overrides ConfigureClient's base with theirs, http://localhost by default.
    [SuppressMessage("Minor Code Smell", "S1075",
        Justification = "In-memory TestServer base address; not a deployment URL.")]
    public static readonly Uri BaseAddress = new("https://auth.example.com");

    // Built here before parallel tests: EnsureServer is not thread-safe, and each build mints a fresh signing
    // key, so a token from one build fails validation against another.
    public ValueTask InitializeAsync()
    {
        _ = Server;
        return ValueTask.CompletedTask;
    }

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment("Test");

        builder.ConfigureTestServices(services =>
        {
            services.AddSingleton<IPostConfigureOptions<OidcOptions>>(_ =>
                new PostConfigureOptions<OidcOptions>(
                    Options.DefaultName,
                    options =>
                    {
                        options.RequireInitialAccessToken = false;
                        EveryGrantTypeForNewClients.Apply(options);
                    }));

            // The suite asks for the error responses of the clients it registers openly
            EveryRedirectUriTrusted.Register(services);
        });
    }

    protected override void ConfigureClient(HttpClient client) => client.BaseAddress = BaseAddress;
}
