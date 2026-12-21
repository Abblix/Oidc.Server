// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;

namespace Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;

// A registered back-channel logout URI makes the client's ID tokens carry sid, so a session revocation reaches them
// and a logout hinting at one needs no confirmation.
public static class SessionLogoutHostExtensions
{
    private static readonly Uri BackChannelLogoutUri = new("https://client.example.com/back-channel-logout");

    public static WebApplicationFactory<Program> WithSessionLogout(
        this WebApplicationFactory<Program> factory,
        Action<OidcOptions>? configure = null)
        => factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
        {
            services.PostConfigure<TestTenantSettings>(tenant =>
            {
                foreach (var clientInfo in tenant.Clients)
                {
                    if (clientInfo.ClientId == TestConstants.ConfidentialClientId)
                        clientInfo.BackChannelLogout = new BackChannelLogoutOptions(BackChannelLogoutUri);
                }
            });

            if (configure != null)
                services.Configure(configure);
        }));
}
