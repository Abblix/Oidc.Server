// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Endpoints.DynamicClientManagement.Interfaces;
using Abblix.Oidc.Server.Endpoints.Introspection.Interfaces;
using Abblix.Oidc.Server.Endpoints.Revocation.Interfaces;
using Abblix.Oidc.Server.Features;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.DependencyInjection;

public class EndpointOptInTests
{
    private static OidcEndpoints EnabledAfter(Action<IServiceCollection> optIn)
    {
        var services = new ServiceCollection();
        optIn(services);
        using var provider = services.BuildServiceProvider();
        return provider.GetRequiredService<IOptions<OidcOptions>>().Value.EnabledEndpoints;
    }

    [Fact]
    public void AddCheckSession_enables_the_CheckSession_flag()
        => Assert.True(EnabledAfter(s => s.AddCheckSession()).HasFlag(OidcEndpoints.CheckSession));

    [Fact]
    public void AddRevocation_enables_the_Revocation_flag()
        => Assert.True(EnabledAfter(s => s.AddRevocation()).HasFlag(OidcEndpoints.Revocation));

    [Fact]
    public void AddIntrospection_enables_the_Introspection_flag()
        => Assert.True(EnabledAfter(s => s.AddIntrospection()).HasFlag(OidcEndpoints.Introspection));

    [Fact]
    public void AddDynamicClientRegistration_enables_the_RegisterClient_flag()
        => Assert.True(EnabledAfter(s => s.AddDynamicClientRegistration()).HasFlag(OidcEndpoints.RegisterClient));

    [Fact]
    public void AddBackChannelAuthentication_enables_the_BackChannelAuthentication_flag()
        => Assert.True(EnabledAfter(s => s.AddBackChannelAuthentication())
            .HasFlag(OidcEndpoints.BackChannelAuthentication));

    [Fact]
    public void AddDeviceAuthorization_enables_the_DeviceAuthorization_flag()
    {
        var enabled = EnabledAfter(s =>
        {
            s.AddDeviceAuthorization();

            // The device options validator (registered by the opt-in) rejects an enabled device endpoint with no
            // settings, so supply a valid configuration; this test asserts the flag flip, not the validator.
            s.Configure<OidcOptions>(o => o.DeviceAuthorization = new DeviceAuthorizationOptions
            {
                VerificationUri = new Uri("https://provider.example/device"),
                CodeLifetime = TimeSpan.FromMinutes(15),
                PollingInterval = TimeSpan.FromSeconds(5),
                DeviceCodeLength = 32,
                UserCodeLength = 8,
            });
        });

        Assert.True(enabled.HasFlag(OidcEndpoints.DeviceAuthorization));
    }

    [Fact]
    public void Each_opt_in_enables_exactly_its_own_endpoint_on_top_of_Base()
    {
        // Device is left out: its options validator requires configured settings
        Assert.Equal(OidcEndpoints.Base | OidcEndpoints.CheckSession,
            EnabledAfter(s => s.AddCheckSession()));
        Assert.Equal(OidcEndpoints.Base | OidcEndpoints.Revocation,
            EnabledAfter(s => s.AddRevocation()));
        Assert.Equal(OidcEndpoints.Base | OidcEndpoints.Introspection,
            EnabledAfter(s => s.AddIntrospection()));
        Assert.Equal(OidcEndpoints.Base | OidcEndpoints.RegisterClient,
            EnabledAfter(s => s.AddDynamicClientRegistration()));
        Assert.Equal(OidcEndpoints.Base | OidcEndpoints.BackChannelAuthentication,
            EnabledAfter(s => s.AddBackChannelAuthentication()));
    }

    [Fact]
    public void AddRevocation_registers_the_revocation_handler()
    {
        var services = new ServiceCollection();
        services.AddRevocation();
        Assert.Contains(services, d => d.ServiceType == typeof(IRevocationHandler));
    }

    [Fact]
    public void AddIntrospection_registers_the_introspection_handler()
    {
        var services = new ServiceCollection();
        services.AddIntrospection();
        Assert.Contains(services, d => d.ServiceType == typeof(IIntrospectionHandler));
    }

    [Fact]
    public void AddDynamicClientRegistration_registers_the_register_client_handler()
    {
        var services = new ServiceCollection();
        services.AddDynamicClientRegistration();
        Assert.Contains(services, d => d.ServiceType == typeof(IRegisterClientHandler));
    }

    [Fact]
    public void All_opt_ins_together_enable_the_full_All_set()
    {
        var enabled = EnabledAfter(s =>
        {
            s.AddCheckSession();
            s.AddRevocation();
            s.AddIntrospection();
            s.AddDynamicClientRegistration();
            s.AddBackChannelAuthentication();
            s.AddDeviceAuthorization();
            s.Configure<OidcOptions>(o => o.DeviceAuthorization = new DeviceAuthorizationOptions
            {
                VerificationUri = new Uri("https://provider.example/device"),
                CodeLifetime = TimeSpan.FromMinutes(15),
                PollingInterval = TimeSpan.FromSeconds(5),
                DeviceCodeLength = 32,
                UserCodeLength = 8,
            });
        });

        Assert.Equal(OidcEndpoints.All, enabled);
    }

    // A second opt-in would compose the validator into itself and deadlock the first backchannel request
    [Fact]
    public void AddBackChannelAuthentication_CalledTwice_IsRejectedInsteadOfDeadlocking()
    {
        var services = new ServiceCollection();
        services.AddBackChannelAuthentication();

        Assert.Throws<InvalidOperationException>(() => services.AddBackChannelAuthentication());
    }
}
