// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Tests.Shared;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Xunit;

namespace Abblix.Oidc.Server.E2E.Tests;

public class TestFactory : SharedHostFactory<Program>, IAsyncLifetime
{
    // Builds the shared host before the parallel test classes touch it: the lazy build is not thread-safe, and a second
    // build mints its own signing key and stores, so a token issued by one fails against the other.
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

    protected override void ConfigureClient(HttpClient client)
    {
        // OIDC MVC controllers carry [RequireHttps]; force the in-memory
        // TestServer client to https on the tenant's host, so Request.IsHttps == true and the request reaches it.
        client.BaseAddress = TestServerAddress.BaseAddress;
    }
}
