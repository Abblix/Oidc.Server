// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using Abblix.Jwt;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Features;
using Abblix.Oidc.Server.Features.BackChannelAuthentication.Interfaces;
using Abblix.Oidc.Server.Features.UserInfo;
using Abblix.Oidc.Server.Mvc;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.BackChannelAuthentication;

public class LongPollingRegistrationTests
{
    // A factory returning null while the feature is off would publish a false non-null through the container.
    [Fact]
    public void TheLongPollingServiceResolvesWhileTheFeatureIsOff()
    {
        var provider = BuildProvider();

        var options = provider.GetRequiredService<IOptions<OidcOptions>>();
        Assert.False(options.Value.BackChannelAuthentication.UseLongPolling);

        Assert.NotNull(provider.GetService<IBackChannelLongPollingService>());
        Assert.NotNull(provider.GetRequiredService<IBackChannelLongPollingService>());
    }

    private static IServiceProvider BuildProvider()
    {
        var services = new ServiceCollection();

        // Host-level prerequisites every real ASP.NET host registers: memory-backed caches for the storages,
        // and stubs for the host-supplied services the CIBA registration transitively touches.
        services.AddDistributedMemoryCache();
        services.AddMemoryCache();
        services.AddSingleton(Mock.Of<IUserCredentialsAuthenticator>());
        services.AddSingleton(Mock.Of<IUserInfoProvider>());

        // CIBA is opt-in and carries a grant handler, so it registers before AddOidcServices composes them.
        // UseLongPolling is left at its default, which is the state under test.
        services.AddBackChannelAuthentication();

        services.AddOidcServices(options =>
        {
            options.Tenants.Add(new TenantDefinition { Id = TestIssuer.TenantId, Issuer = TestConstants.DefaultIssuer, SigningKeys = [JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256)] });
            options.RequireInitialAccessToken = false;
        });

        return services.BuildServiceProvider();
    }
}
