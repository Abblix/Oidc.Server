// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Endpoints.BackChannelAuthentication;
using Abblix.Oidc.Server.Features;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.UserInfo;
using Abblix.Oidc.Server.Mvc;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.BackChannelAuthentication;

// Driven through a host's container with backchannel authentication on, so the check is held to its rules
// and to being registered by that opt-in.
public class BackChannelAuthenticationOptionsValidatorTests
{
    private static readonly TimeSpan OneSecond = TimeSpan.FromSeconds(1);

    public static TheoryData<TimeSpan, TimeSpan> RefusedDefaults => new()
    {
        { TimeSpan.Zero, TimeSpan.FromMinutes(30) },
        { -OneSecond, TimeSpan.FromMinutes(30) },
        { TimeSpan.FromMinutes(31), TimeSpan.FromMinutes(30) },
    };

    // A pending request is retained for its lifetime plus the maximum, which an oversized one cannot compute.
    public static TheoryData<TimeSpan> RefusedMaximums => new()
    {
        TimeSpan.Zero,
        -OneSecond,
        TimeSpan.MaxValue,
        BackChannelAuthenticationOptionsValidator.LongestMaximumExpiry + TimeSpan.FromTicks(1),
    };

    [Theory]
    [MemberData(nameof(RefusedDefaults))]
    public void ADefaultTheServerCannotServeIsRefusedNamingIt(TimeSpan defaultExpiry, TimeSpan maximumExpiry)
    {
        var failure = RefusalOf(defaultExpiry, maximumExpiry);

        Assert.Contains(nameof(BackChannelAuthenticationOptions.DefaultExpiry), failure.Message);
    }

    // The refusal of a default names the maximum too, so the message must also not name the default.
    [Theory]
    [MemberData(nameof(RefusedMaximums))]
    public void AMaximumTheServerCannotServeIsRefusedNamingIt(TimeSpan maximumExpiry)
    {
        var failure = RefusalOf(TimeSpan.FromMinutes(5), maximumExpiry);

        Assert.Contains(nameof(BackChannelAuthenticationOptions.MaximumExpiry), failure.Message);
        Assert.DoesNotContain(nameof(BackChannelAuthenticationOptions.DefaultExpiry), failure.Message);
    }

    private static OptionsValidationException RefusalOf(TimeSpan defaultExpiry, TimeSpan maximumExpiry)
    {
        var provider = BuildProvider(defaultExpiry, maximumExpiry);

        return Assert.Throws<OptionsValidationException>(
            () => provider.GetRequiredService<IOptions<OidcOptions>>().Value);
    }

    // The control for ADefaultTheServerCannotServeIsRefusedNamingIt.
    [Theory]
    [InlineData(5, 30)]
    [InlineData(30, 30)]
    public void ALifetimeTheServerCanServeIsAccepted(int defaultMinutes, int maximumMinutes)
    {
        var provider = BuildProvider(TimeSpan.FromMinutes(defaultMinutes), TimeSpan.FromMinutes(maximumMinutes));

        var settings = provider.GetRequiredService<IOptions<OidcOptions>>().Value.BackChannelAuthentication;
        Assert.Equal(TimeSpan.FromMinutes(maximumMinutes), settings.MaximumExpiry);
    }

    [Fact]
    public void TheLongestMaximumIsAccepted()
    {
        var longest = BackChannelAuthenticationOptionsValidator.LongestMaximumExpiry;
        var provider = BuildProvider(TimeSpan.FromMinutes(5), longest);

        Assert.Equal(
            longest,
            provider.GetRequiredService<IOptions<OidcOptions>>().Value.BackChannelAuthentication.MaximumExpiry);
    }

    // A longest binding message of no length would refuse every request carrying one.
    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    public void ALongestBindingMessageOfNoLengthIsRefusedNamingIt(int maximumLength)
    {
        var provider = BuildProvider(TimeSpan.FromMinutes(5), TimeSpan.FromMinutes(30), maximumLength);

        var failure = Assert.Throws<OptionsValidationException>(
            () => provider.GetRequiredService<IOptions<OidcOptions>>().Value);
        Assert.Contains(nameof(BackChannelAuthenticationOptions.MaximumBindingMessageLength), failure.Message);
    }

    // The control for ALongestBindingMessageOfNoLengthIsRefusedNamingIt.
    [Fact]
    public void TheShortestPositiveLongestBindingMessageIsAccepted()
    {
        var provider = BuildProvider(TimeSpan.FromMinutes(5), TimeSpan.FromMinutes(30), maximumBindingMessageLength: 1);

        Assert.Equal(
            1,
            provider.GetRequiredService<IOptions<OidcOptions>>().Value.BackChannelAuthentication
                .MaximumBindingMessageLength);
    }

    private static ServiceProvider BuildProvider(
        TimeSpan defaultExpiry,
        TimeSpan maximumExpiry,
        int? maximumBindingMessageLength = null)
    {
        var services = new ServiceCollection();
        services.AddDistributedMemoryCache();
        services.AddMemoryCache();
        services.AddSingleton(Mock.Of<IUserCredentialsAuthenticator>());
        services.AddSingleton(Mock.Of<IUserInfoProvider>());

        services.AddBackChannelAuthentication();
        services.AddOidcServices(options =>
        {
            options.Tenants.Add(new TenantDefinition
            {
                Id = TestIssuer.TenantId,
                Issuer = TestConstants.DefaultIssuer,
                SigningKeys = [JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256)],
            });
            options.RequireInitialAccessToken = false;
            options.BackChannelAuthentication.DefaultExpiry = defaultExpiry;
            options.BackChannelAuthentication.MaximumExpiry = maximumExpiry;
            if (maximumBindingMessageLength is { } length)
                options.BackChannelAuthentication.MaximumBindingMessageLength = length;
        });

        return services.BuildServiceProvider();
    }
}
