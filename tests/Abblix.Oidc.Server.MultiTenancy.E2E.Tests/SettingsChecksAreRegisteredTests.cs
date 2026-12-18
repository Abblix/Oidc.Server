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
using Abblix.Oidc.Server.AspNetCore.MultiTenancy;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Features;
using Abblix.Jwt;
using Abblix.Jwt.ExternalKeys;
using Abblix.Oidc.Server.SharedSignals;
using Abblix.SecurityEvents.Infrastructure;
using SecurityEventsRegistration = Abblix.SecurityEvents.Infrastructure.ServiceCollectionExtensions;
using Abblix.SharedSignals.Infrastructure;
using Abblix.SharedSignals.Transmitter;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Xunit;
using Abblix.Oidc.Server.Features.ClientIdMetadataDocuments;
using Abblix.Oidc.Server.Features.Consents;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.MinimalApi;


namespace Abblix.Oidc.Server.MultiTenancy.E2E.Tests;

// A check never registered still passes every test calling it directly, so every check found in the compiled packages
// must be wired by the server with each feature that has a call of its own turned on.
public class SettingsChecksAreRegisteredTests
{
    private static readonly Assembly[] Packages =
    [
        typeof(JsonWebKey).Assembly,
        typeof(OidcOptions).Assembly,
        typeof(SharedSignalsTransmitterOptions).Assembly,
        typeof(SecurityEventsRegistration).Assembly,
        typeof(MultiTenancyExtensions).Assembly,
        typeof(SharedSignalsMultiTenancyExtensions).Assembly,
    ];

    [Fact]
    public void EveryCheckOfAServerSetting_IsRegisteredByTheServer()
    {
        var checks = Packages
            .SelectMany(package => package.GetTypes())
            .Where(type => type is { IsAbstract: false, IsInterface: false } && type.GetInterfaces().Any(IsSettingsCheck))
            .ToHashSet();
        Assert.Contains(typeof(ClockSkewValidator), checks);
        Assert.Contains(typeof(ClockSkewCeilingCheck), checks);

        var services = new ServiceCollection();
        services.AddBackChannelAuthentication();
        services.AddDeviceAuthorization();
        services.AddDynamicClientRegistration();
        services.AddConsentGrantedForEveryClient();
        services.RequireKeyPlacement();
        services.AddKeyRing(new MintedKeys { KeyEncryptionKeyName = "kek" });
        services.AddSecurityEvents();
        services.AddSharedSignalsTransmitter(new SharedSignalsTransmitterOptions
        {
            Issuer = "https://idp.example.com",
            JwksUri = new UriBuilder(Uri.UriSchemeHttps, "idp.example.com") { Path = ".well-known/jwks" }.Uri,
            EventsSupported = ["https://schemas.openid.net/secevent/caep/event-type/session-revoked"],
        });
        services.AddOidcServices(_ => { }).AddSharedSignals().AddClientIdMetadataDocuments();
        var registered = services
            .Where(descriptor => IsSettingsCheck(descriptor.ServiceType))
            .Select(descriptor => descriptor.ImplementationType)
            .ToHashSet();

        var unregistered = checks
            .Where(check => !registered.Contains(check))
            .Select(check => check.Name)
            .Order(StringComparer.Ordinal)
            .ToArray();
        Assert.True(unregistered.Length == 0, string.Join(", ", unregistered));
    }

    private static bool IsSettingsCheck(Type type)
        => type == typeof(ITenantsCheck) ||
           type is { IsGenericType: true } && type.GetGenericTypeDefinition() == typeof(IValidateOptions<>);
}
