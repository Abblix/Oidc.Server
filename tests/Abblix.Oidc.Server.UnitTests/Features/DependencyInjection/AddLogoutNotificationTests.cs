// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Microsoft.AspNetCore.Mvc;
using System;
using System.Linq;
using Abblix.DependencyInjection;
using Abblix.Jwt;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features;
using Abblix.Oidc.Server.Features.LogoutNotification;
using Abblix.Oidc.Server.Features.UserInfo;
using Abblix.Oidc.Server.Mvc;
using Abblix.Oidc.Server.AspNetCore.Formatters;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Microsoft.Extensions.DependencyInjection;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.DependencyInjection;

// A channel added after AddLogoutNotification must join the composite: beside it, it would win the singular resolve
// and logout would notify one channel while discovery describes another
public class AddLogoutNotificationTests
{
    [Fact]
    public void ANotifierAddedAfterCompositionJoinsTheFamilyRatherThanUnseatingIt()
    {
        var services = new ServiceCollection();
        services.AddLogoutNotification();

        services.AddBackChannelLogout();
        services.AddFrontChannelLogout();

        // The composite is what the end-session endpoint and the discovery handler resolve, and it is singular,
        // so the only plain registration of the family interface must be the composite itself.
        var plain = Assert.Single(
            services, descriptor => descriptor.ServiceType == typeof(ILogoutNotifier) && !descriptor.IsKeyedService);
        Assert.Equal(typeof(CompositeLogoutNotifier), plain.ResolveImplementationType());

        Assert.Equal(
            [typeof(NoLogoutNotifier), typeof(BackChannelLogoutNotifier), typeof(FrontChannelLogoutNotifier)],
            services
                .Where(descriptor => descriptor.ServiceType == typeof(ILogoutNotifier) && descriptor.IsKeyedService)
                .Select(descriptor => descriptor.ResolveImplementationType()));
    }

    [Fact]
    public void AHostThatChoseNoChannel_AnswersThatItServesNone()
    {
        using var provider = BuildProvider(_ => { });
        var notifier = provider.CreateScope().ServiceProvider.GetRequiredService<ILogoutNotifier>();

        // The question is asked of a live provider rather than of the collection, because what the discovery
        // handler meets is a resolve: a family left empty would compose to nothing and throw here.
        Assert.IsType<CompositeLogoutNotifier>(notifier);
        Assert.False(notifier.FrontChannelLogoutSupported);
        Assert.False(notifier.BackChannelLogoutSupported);
    }

    [Fact]
    public void AHostThatChoseNoChannel_CanResolveTheEndSessionResponseFormatter()
    {
        using var provider = BuildProvider(_ => { });

        using var scope = provider.CreateScope();

        // The formatter answering a logout request needs the page builder, so a host serving no channel
        // has to build both.
        Assert.NotNull(scope.ServiceProvider.GetService<IFrontChannelLogoutService>());
        Assert.NotNull(scope.ServiceProvider.GetService<IEndSessionResponseFormatter<ActionResult>>());
    }

    [Fact]
    public void TheBackChannelChosenAfterTheFullRegistration_IsTheOnlyChannelServed()
        => AssertOnlyTheChosenChannelIsServed(
            services => services.AddBackChannelLogout(),
            frontChannelServed: false,
            backChannelServed: true);

    [Fact]
    public void TheFrontChannelChosenAfterTheFullRegistration_IsTheOnlyChannelServed()
        => AssertOnlyTheChosenChannelIsServed(
            services => services.AddFrontChannelLogout(),
            frontChannelServed: true,
            backChannelServed: false);

    private static void AssertOnlyTheChosenChannelIsServed(
        Action<IServiceCollection> hostCall,
        bool frontChannelServed,
        bool backChannelServed)
    {
        using var provider = BuildProvider(hostCall);
        var notifier = provider.CreateScope().ServiceProvider.GetRequiredService<ILogoutNotifier>();

        Assert.IsType<CompositeLogoutNotifier>(notifier);
        Assert.Equal(frontChannelServed, notifier.FrontChannelLogoutSupported);
        Assert.Equal(backChannelServed, notifier.BackChannelLogoutSupported);
    }

    private static ServiceProvider BuildProvider(Action<IServiceCollection> hostCall)
    {
        var services = new ServiceCollection();
        services.AddDistributedMemoryCache();
        services.AddMemoryCache();
        services.AddSingleton(Mock.Of<IUserInfoProvider>());

        services.AddOidcServices(options =>
        {
            options.Tenants.Add(new TenantDefinition { Id = TestIssuer.TenantId, Issuer = TestConstants.DefaultIssuer, SigningKeys = [JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256)] });
        });

        hostCall(services);

        return services.BuildServiceProvider();
    }
}
