// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Threading;
using System.Threading.Tasks;
using Abblix.Jwt.ReplayPrevention;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.ReplayPrevention;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.ReplayPrevention;

// A reservation expiring first is a silent replay hole. The bearer grant follows the deployment's setting and a
// client assertion the profile's window, so retention has to cover the larger of the two
public class ConfiguredReplayCacheTests
{
    private static readonly DateTimeOffset Expiry = new(2026, 1, 1, 12, 0, 0, TimeSpan.Zero);

    private sealed class RecordingCache : IReplayCache
    {
        public DateTimeOffset? Reserved { get; private set; }

        public Task<bool> TryReserveAsync(
            string identifier, DateTimeOffset expiresAt, CancellationToken cancellationToken = default)
        {
            Reserved = expiresAt;
            return Task.FromResult(true);
        }

        public string? Released { get; private set; }

        public Task ReleaseAsync(string identifier, CancellationToken cancellationToken = default)
        {
            Released = identifier;
            return Task.CompletedTask;
        }
    }

    private static async Task<DateTimeOffset> ReservedDeadline(TimeSpan? configured)
    {
        var inner = new RecordingCache();
        var cache = new ConfiguredReplayCache(
            NullLogger<ConfiguredReplayCache>.Instance,
            inner,
            new OptionsMonitorStub(new OidcOptions
            {
                JwtBearer = new JwtBearerOptions { ClockSkew = configured },
            }));

        Assert.True(await cache.TryReserveAsync("jti", Expiry, TestContext.Current.CancellationToken));

        return inner.Reserved!.Value;
    }

    // A back-channel logout receiver can share this cache, and a swallowed release leaves a failed Logout Token
    // refused as a replay when the provider sends it again
    [Fact]
    public async Task AReleaseReachesTheStore()
    {
        var inner = new RecordingCache();
        var logs = new RecordingLoggerFactory();
        var cache = new ConfiguredReplayCache(
            new Logger<ConfiguredReplayCache>(logs), inner, new OptionsMonitorStub(new OidcOptions()));

        await cache.ReleaseAsync("token-released", TestContext.Current.CancellationToken);

        Assert.Equal("token-released", inner.Released);

        // Without a line of its own, a debug log shows the same identifier reserved twice with
        // nothing between, which reads as the guard letting a replay through.
        Assert.Contains(
            logs.Entries,
            entry => entry.EventId.Id == LogEvents.Tokens.ConfiguredReplayCache.Released
                     && entry.Message.Contains("token-released", StringComparison.Ordinal));
    }

    private static TimeSpan AssertionWindow
        => SecurityProfileRequirements.Resolve(ClientSecurityProfile.None).DefaultClockSkew.Past;

    [Fact]
    public async Task AShorterConfiguredWindow_DoesNotShortenTheRetention()
    {
        var configured = AssertionWindow - TimeSpan.FromMinutes(1);

        var reserved = await ReservedDeadline(configured);

        Assert.True(
            reserved >= Expiry + AssertionWindow,
            $"retained until {reserved:O} while an assertion is accepted until "
            + $"{Expiry + AssertionWindow:O}");
    }

    [Fact]
    public async Task ALongerConfiguredWindow_IsHonoured()
    {
        var configured = AssertionWindow + TimeSpan.FromMinutes(1);

        var reserved = await ReservedDeadline(configured);

        Assert.Equal(Expiry + configured, reserved);
    }

    [Fact]
    public async Task NothingConfigured_RetainsForTheProfilesWindow()
    {
        var reserved = await ReservedDeadline(null);

        Assert.Equal(Expiry + AssertionWindow, reserved);
    }

    [Fact]
    public void TheAssertionWindow_IsNotZero()
    {
        Assert.True(AssertionWindow > TimeSpan.Zero);
    }

    private sealed class OptionsMonitorStub(OidcOptions value) : IOptionsMonitor<OidcOptions>
    {
        public OidcOptions CurrentValue => value;

        public OidcOptions Get(string? name) => value;

        public IDisposable? OnChange(Action<OidcOptions, string?> listener) => null;
    }
}
