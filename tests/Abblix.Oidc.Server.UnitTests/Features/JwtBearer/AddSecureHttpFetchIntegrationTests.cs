// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Endpoints;
using Abblix.Oidc.Server.Features;
using Abblix.Oidc.Server.Features.JwtBearer;
using Abblix.Oidc.Server.Features.SecureHttpFetch;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.JwtBearer;

public class AddSecureHttpFetchIntegrationTests
{
    [Fact]
    public void AddSecureHttpFetch_ThenAddJwtBearerServices_ShouldResolveJwtBearerIssuerProvider()
    {
        var services = new ServiceCollection();

        services.AddMemoryCache();
        // The replay cache requires the two registrations below.
        services.AddDistributedMemoryCache();
        services.AddSingleton(System.TimeProvider.System);
        services.AddOptions();
        services.AddLogging();

        services.AddSecureHttpFetch();
        services.AddJwtBearerGrant();

        var serviceProvider = services.BuildServiceProvider();

        var exception = Record.Exception(() =>
        {
            var provider = serviceProvider.GetRequiredService<IJwtBearerIssuerProvider>();
            Assert.NotNull(provider);
        });

        Assert.Null(exception);
    }

    [Fact]
    public void KeyedSecureHttpFetcher_ShouldBeCachingDecorator()
    {
        var services = new ServiceCollection();
        services.AddMemoryCache();
        services.AddDistributedMemoryCache();
        services.AddSingleton(System.TimeProvider.System);
        services.AddOptions();
        services.AddLogging();

        services.AddSecureHttpFetch();
        services.AddJwtBearerGrant();

        var serviceProvider = services.BuildServiceProvider();

        var keyedFetcher = serviceProvider.GetRequiredKeyedService<ISecureHttpFetcher>(
            KeySetOwners.Issuer);

        Assert.NotNull(keyedFetcher);
        Assert.IsType<CachingSecureHttpFetcherDecorator>(keyedFetcher);
    }

    [Theory]
    [InlineData(KeySetOwners.Client)]
    [InlineData(KeySetOwners.Resource)]
    [InlineData(KeySetOwners.SoftwareStatementIssuer)]
    [InlineData(KeySetOwners.Issuer)]
    public void EveryKeySetConsumer_ResolvesACachingFetcher(string consumer)
    {
        var services = new ServiceCollection();
        services.AddMemoryCache();
        services.AddDistributedMemoryCache();
        services.AddSingleton(System.TimeProvider.System);
        services.AddOptions();
        services.AddLogging();

        services.AddSecureHttpFetch();
        services.AddJwtBearerGrant();

        var serviceProvider = services.BuildServiceProvider();

        var fetcher = serviceProvider.GetRequiredKeyedService<ISecureHttpFetcher>(consumer);

        Assert.IsType<CachingSecureHttpFetcherDecorator>(fetcher);
    }

    [Fact]
    public void NonKeyedSecureHttpFetcher_ShouldBeBaseImplementation()
    {
        var services = new ServiceCollection();
        services.AddMemoryCache();
        services.AddDistributedMemoryCache();
        services.AddSingleton(System.TimeProvider.System);
        services.AddOptions();
        services.AddLogging();

        services.AddSecureHttpFetch();
        services.AddJwtBearerGrant();

        var serviceProvider = services.BuildServiceProvider();

        var baseFetcher = serviceProvider.GetRequiredService<ISecureHttpFetcher>();

        Assert.NotNull(baseFetcher);
        Assert.IsType<SecureHttpFetcher>(baseFetcher);
    }
}
