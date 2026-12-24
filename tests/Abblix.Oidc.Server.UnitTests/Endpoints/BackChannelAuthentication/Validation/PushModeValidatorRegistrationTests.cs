// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Linq;
using System.Reflection;
using Abblix.Jwt;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Endpoints.BackChannelAuthentication.Validation;
using Abblix.Oidc.Server.Features;
using Abblix.Oidc.Server.Features.UserInfo;
using Abblix.Oidc.Server.Mvc;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Microsoft.Extensions.DependencyInjection;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.BackChannelAuthentication.Validation;

// Without the registration push-mode requests go unchecked for the notification token and endpoint.
// PingModeValidator is asserted too, telling a missing validator apart from a broken inspection.
public class PushModeValidatorRegistrationTests
{
    [Fact]
    public void AddOidcServices_WiresBothPingAndPushModeValidatorsIntoTheBackChannelPipeline()
    {
        var provider = BuildProvider();

        var composite = provider.GetRequiredService<IBackChannelAuthenticationContextValidator>();
        var validators = ExtractComposedValidators(composite);

        Assert.Contains(validators, v => v is PingModeValidator);
        Assert.Contains(validators, v => v is PushModeValidator);
    }

    // Wired so a malformed essential acr requirement is refused on arrival,
    // and the host is handed the levels it has to meet.
    [Fact]
    public void AddOidcServices_WiresTheRequiredAcrReaderIntoTheBackChannelPipeline()
    {
        var validators = ExtractComposedValidators(
            BuildProvider().GetRequiredService<IBackChannelAuthenticationContextValidator>());

        Assert.Contains(validators, v => v is RequiredAuthContextClassRefValidator);
    }

    private static IBackChannelAuthenticationContextValidator[] ExtractComposedValidators(
        IBackChannelAuthenticationContextValidator composite)
    {
        // Compose() replaces the individual validator descriptors with a composite, so its injected array is read back,
        // located by field type rather than by the compiler-generated name.
        var field = composite.GetType()
            .GetFields(BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public)
            .Single(f => f.FieldType == typeof(IBackChannelAuthenticationContextValidator[]));

        return (IBackChannelAuthenticationContextValidator[])field.GetValue(composite)!;
    }

    private static IServiceProvider BuildProvider()
    {
        var services = new ServiceCollection();

        // Host-level prerequisites every real ASP.NET host registers: memory-backed caches for the storages,
        // and stubs for the host-supplied services the CIBA validator pipeline touches.
        services.AddDistributedMemoryCache();
        services.AddMemoryCache();
        services.AddSingleton(Mock.Of<IUserCredentialsAuthenticator>());
        services.AddSingleton(Mock.Of<IUserInfoProvider>());

        // CIBA is opt-in (off in the OidcEndpoints.Base set) and carries a grant handler, so it must be
        // registered before AddOidcServices composes the grant handlers. This test inspects its validator pipeline.
        services.AddBackChannelAuthentication();

        services.AddOidcServices(options =>
        {
            options.Tenants.Add(new TenantDefinition { Id = TestIssuer.TenantId, Issuer = TestConstants.DefaultIssuer, SigningKeys = [JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256)] });
            options.RequireInitialAccessToken = false;
        });

        return services.BuildServiceProvider();
    }
}
