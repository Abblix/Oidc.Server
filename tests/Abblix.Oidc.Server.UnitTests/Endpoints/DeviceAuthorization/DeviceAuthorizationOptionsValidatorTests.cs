// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Endpoints.DeviceAuthorization;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.DeviceAuthorization;

public class DeviceAuthorizationOptionsValidatorTests
{
    private static readonly DeviceAuthorizationOptionsValidator Validator = new();

    private static DeviceAuthorizationOptions ValidSettings() => new()
    {
        VerificationUri = new Uri("https://auth.example.com/device"),
        CodeLifetime = TimeSpan.FromMinutes(15),
        PollingInterval = TimeSpan.FromSeconds(5),
        DeviceCodeLength = 32,
        UserCodeLength = 8,
    };

    // Each of these reads as a stricter setting but leaves a brute-force limit unable to fire.
    [Theory]
    [InlineData(64, 10, 60, 120)]
    [InlineData(3, 10, 60, 120, 0)]
    [InlineData(3, 10, 60, 120, 64)]
    [InlineData(3, 10, 60, 120, 5, 0)]
    [InlineData(0, 10, 60, 120)]
    [InlineData(3, 0, 60, 120)]
    [InlineData(3, 10, 0, 120)]
    [InlineData(3, 10, 60, 30)]
    public void Fails_when_a_brute_force_limit_cannot_fire(
        int failuresBeforeBackoff, int addressCap, int windowSeconds, int stateSeconds,
        int attemptsPerCode = 5, int serverBudget = 100)
    {
        var settings = ValidSettings();
        settings.MaxUserCodeAttempts = attemptsPerCode;
        settings.MaxFailedAttemptsPerWindow = serverBudget;
        settings.MaxFailuresBeforeBackoff = failuresBeforeBackoff;
        settings.MaxAddressFailuresPerWindow = addressCap;
        settings.RateLimitWindow = TimeSpan.FromSeconds(windowSeconds);
        settings.RateLimitRetention = TimeSpan.FromSeconds(stateSeconds);

        var options = new OidcOptions { EnabledEndpoints = OidcEndpoints.All, DeviceAuthorization = settings };

        Assert.True(Validator.Validate(null, options).Failed);
    }

    // A code lifetime of no length expires every code at issue. A backoff ceiling or polling interval of no length
    // is a valid choice and is deliberately not refused.
    [Theory]
    [InlineData(3600, 5, 0)]
    public void Fails_when_a_duration_switches_a_limit_off(
        int backoffCapSeconds, int pollingSeconds, int codeLifetimeMinutes)
    {
        var settings = ValidSettings();
        settings.MaxBackoffDuration = TimeSpan.FromSeconds(backoffCapSeconds);
        settings.PollingInterval = TimeSpan.FromSeconds(pollingSeconds);
        settings.CodeLifetime = TimeSpan.FromMinutes(codeLifetimeMinutes);

        var options = new OidcOptions { EnabledEndpoints = OidcEndpoints.All, DeviceAuthorization = settings };

        Assert.True(Validator.Validate(null, options).Failed);
    }

    // Retention equal to the window is accepted: a record claimed inside a window outlives that window.
    [Theory]
    [InlineData("polling interval of no length")]
    [InlineData("backoff ceiling of no length")]
    [InlineData("retention equal to the window")]
    public void Succeeds_for_settings_that_only_look_like_mistakes(string setting)
    {
        var settings = ValidSettings();
        switch (setting)
        {
            case "polling interval of no length":
                settings.PollingInterval = TimeSpan.Zero;
                break;
            case "backoff ceiling of no length":
                settings.MaxBackoffDuration = TimeSpan.Zero;
                break;
            case "retention equal to the window":
                settings.RateLimitRetention = settings.RateLimitWindow;
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(setting), setting, null);
        }

        var options = new OidcOptions { EnabledEndpoints = OidcEndpoints.All, DeviceAuthorization = settings };

        Assert.True(Validator.Validate(null, options).Succeeded);
    }

    // The two limits' defaults are unrelated, so a host may set the address cap above the server-wide budget.
    [Fact]
    public void The_address_cap_is_the_narrower_shipped_number_and_nothing_holds_it_there()
    {
        var settings = ValidSettings();

        Assert.True(settings.MaxAddressFailuresPerWindow < settings.MaxFailedAttemptsPerWindow);

        settings.MaxAddressFailuresPerWindow = settings.MaxFailedAttemptsPerWindow + 1;

        var options = new OidcOptions { EnabledEndpoints = OidcEndpoints.All, DeviceAuthorization = settings };

        Assert.True(Validator.Validate(null, options).Succeeded);
    }

    [Fact]
    public void Fails_when_device_endpoint_enabled_but_settings_absent()
    {
        var options = new OidcOptions { EnabledEndpoints = OidcEndpoints.All, DeviceAuthorization = null };

        Assert.True(Validator.Validate(null, options).Failed);
    }

    [Fact]
    public void Succeeds_when_device_endpoint_disabled_even_without_settings()
    {
        var options = new OidcOptions
        {
            EnabledEndpoints = OidcEndpoints.All & ~OidcEndpoints.DeviceAuthorization,
            DeviceAuthorization = null,
        };

        Assert.True(Validator.Validate(null, options).Succeeded);
    }

    [Fact]
    public void Succeeds_when_device_endpoint_enabled_and_settings_present()
    {
        var options = new OidcOptions { EnabledEndpoints = OidcEndpoints.All, DeviceAuthorization = ValidSettings() };

        Assert.True(Validator.Validate(null, options).Succeeded);
    }
}
