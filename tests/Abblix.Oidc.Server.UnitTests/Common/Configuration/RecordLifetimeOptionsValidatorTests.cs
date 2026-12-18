// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using Abblix.Oidc.Server.Common.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Common.Configuration;

public class RecordLifetimeOptionsValidatorTests
{
    private static bool Fails(TimeSpan retention)
        => new RecordLifetimeOptionsValidator()
            .Validate(null, new OidcOptions { SessionClientsRetention = retention })
            .Failed;

    [Fact]
    public void The_default_retention_is_accepted()
    {
        Assert.False(new RecordLifetimeOptionsValidator().Validate(null, new OidcOptions()).Failed);
    }

    [Fact]
    public void The_shortest_allowed_retention_is_accepted()
    {
        Assert.False(Fails(RecordLifetimeOptionsValidator.MinSessionClientsRetention));
    }

    // A retention shorter than a renewal could take would give the storage an expiry already past.
    [Fact]
    public void A_retention_just_under_the_shortest_allowed_is_refused()
    {
        Assert.True(Fails(RecordLifetimeOptionsValidator.MinSessionClientsRetention - TimeSpan.FromTicks(1)));
    }

    [Fact]
    public void A_retention_of_zero_is_refused()
    {
        Assert.True(Fails(TimeSpan.Zero));
    }

    [Fact]
    public void A_negative_retention_is_refused()
    {
        Assert.True(Fails(TimeSpan.FromDays(-1)));
    }

    [Fact]
    public void The_composition_refuses_a_retention_of_zero()
    {
        var services = new ServiceCollection();
        services.AddDistributedMemoryCache();
        services.AddOidcCore(options => options.SessionClientsRetention = TimeSpan.Zero);
        using var provider = services.BuildServiceProvider();

        var refusal = Assert.Throws<OptionsValidationException>(
            () => provider.GetRequiredService<IOptions<OidcOptions>>().Value);

        Assert.Contains(refusal.Failures, failure => failure.Contains(nameof(OidcOptions.SessionClientsRetention)));
    }

    // The storage would decline to write such a record, so a deployment would boot and every logout
    // question would fault.
    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    public void A_logout_confirmation_lifetime_that_keeps_nothing_is_refused(int minutes)
    {
        var refused = new RecordLifetimeOptionsValidator().Validate(
            null,
            new OidcOptions { LogoutConfirmationLifetime = TimeSpan.FromMinutes(minutes) });

        Assert.True(refused.Failed);
        Assert.Contains(nameof(OidcOptions.LogoutConfirmationLifetime), refused.FailureMessage);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    public void A_client_assertion_lifetime_letting_nothing_through_is_refused(int minutes)
    {
        var refused = new RecordLifetimeOptionsValidator().Validate(
            null,
            new OidcOptions { ClientAssertionMaxLifetime = TimeSpan.FromMinutes(minutes) });

        Assert.True(refused.Failed);
        Assert.Contains(nameof(OidcOptions.ClientAssertionMaxLifetime), refused.FailureMessage);
        Assert.False(new RecordLifetimeOptionsValidator().Validate(null, new OidcOptions()).Failed);
    }

    [Fact]
    public void The_composition_refuses_a_logout_confirmation_lifetime_of_zero()
    {
        var services = new ServiceCollection();
        services.AddDistributedMemoryCache();
        services.AddOidcCore(options => options.LogoutConfirmationLifetime = TimeSpan.Zero);
        using var provider = services.BuildServiceProvider();

        var refusal = Assert.Throws<OptionsValidationException>(
            () => provider.GetRequiredService<IOptions<OidcOptions>>().Value);

        Assert.Contains(
            refusal.Failures,
            failure => failure.Contains(nameof(OidcOptions.LogoutConfirmationLifetime)));
    }
}
