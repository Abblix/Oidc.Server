// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Collections.Generic;
using System.Linq;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Common.Configuration;

// Where a profile names a bound the validator holds it anyway; this guard keeps a deployment from
// reading back a number that is not honored. RFC 7523 Section 3 leaves an unprofiled tenant free.
public class ClockSkewCeilingCheckTests
{
    private static List<TenantRefusal> Check(
        TimeSpan? skew,
        ClientSecurityProfile profile = ClientSecurityProfile.Fapi2)
        => new ClockSkewCeilingCheck().Check(
            [
                new TenantDefinition
                {
                    Id = "acme",
                    Issuer = new Uri("https://auth.example.com"),
                    DefaultSecurityProfile = profile,
                },
            ],
            new OidcOptions { JwtBearer = new JwtBearerOptions { ClockSkew = skew } }).ToList();

    // The control for AboveTheCeiling_Refuses and TheLibraryDefault_SetExplicitly_Refuses.
    [Theory]
    [InlineData(0)]
    [InlineData(10)]
    [InlineData(59)]
    [InlineData(60)]
    public void WithinTheRange_Passes(int seconds)
    {
        Assert.Empty(Check(TimeSpan.FromSeconds(seconds)));
    }

    [Theory]
    [InlineData(61)]
    [InlineData(300)]
    public void AboveTheCeiling_Refuses(int seconds)
    {
        var refusal = Assert.Single(Check(TimeSpan.FromSeconds(seconds)));

        Assert.Equal("acme", Assert.Single(refusal.TenantIds));
        Assert.Contains(
            $"{nameof(OidcOptions)}.{nameof(OidcOptions.JwtBearer)}.{nameof(JwtBearerOptions.ClockSkew)}",
            refusal.Message);
    }

    // Nothing set asks the profile to decide; the same number written in configuration asks for a
    // window the profile does not permit.
    [Fact]
    public void TheLibraryDefault_SetExplicitly_Refuses()
    {
        Assert.NotEmpty(Check(TimeSpan.FromMinutes(5)));
    }

    // RFC 7523 Section 3 allows for clock skew and names no bound, so no profile means any value.
    [Theory]
    [InlineData(300)]
    [InlineData(3600)]
    public void WithNoProfile_AnythingPasses(int seconds)
    {
        Assert.Empty(Check(TimeSpan.FromSeconds(seconds), ClientSecurityProfile.None));
    }

    // An undefined profile is the profiles check's to name; refusing here too reports one tenant twice.
    [Fact]
    public void AnUndefinedProfile_IsLeftToTheCheckOfTheProfiles()
    {
        Assert.Empty(Check(TimeSpan.FromMinutes(5), (ClientSecurityProfile)7));
    }

    // A negative value is ClockSkewValidator's to refuse, once for the server rather than per tenant.
    [Fact]
    public void Negative_IsLeftToTheValidator()
    {
        Assert.Empty(Check(TimeSpan.FromSeconds(-1)));
    }

    [Theory]
    [InlineData(ClientSecurityProfile.None)]
    [InlineData(ClientSecurityProfile.Fapi2)]
    public void NothingSet_Passes(ClientSecurityProfile profile)
    {
        Assert.Empty(Check(null, profile));
    }

    // FAPI 2.0 section 5.3.2.1 makes the two directions different numbers, so both are asserted.
    [Theory]
    [InlineData(ClientSecurityProfile.None, 300, 300)]
    [InlineData(ClientSecurityProfile.Fapi2, 0, 10)]
    public void NothingSet_ResolvesToTheProfilesAnswer(
        ClientSecurityProfile profile, int pastSeconds, int futureSeconds)
    {
        var options = new JwtBearerOptions();

        var skew = options.ResolveClockSkew(SecurityProfileRequirements.Resolve(profile));

        Assert.Equal(TimeSpan.FromSeconds(pastSeconds), skew.Past);
        Assert.Equal(TimeSpan.FromSeconds(futureSeconds), skew.Future);
    }

    // FAPI 2.0 section 5.3.2.1 names the tolerance a server shall accept apart from the furthest date
    // allowed. No profile means the library default and no ceiling (RFC 7523 Section 3).
    [Theory]
    [InlineData(ClientSecurityProfile.None, 300, 300, null)]
    [InlineData(ClientSecurityProfile.Fapi2, 0, 10, 60)]
    public void EachProfileCarriesItsOwnToleranceAndCeiling(
        ClientSecurityProfile profile, int pastSeconds, int futureSeconds, int? ceilingSeconds)
    {
        var requirements = SecurityProfileRequirements.Resolve(profile);

        Assert.Equal(
            TimeSpan.FromSeconds(pastSeconds),
            requirements.DefaultClockSkew.Past);

        Assert.Equal(
            TimeSpan.FromSeconds(futureSeconds),
            requirements.DefaultClockSkew.Future);

        Assert.Equal(
            ceilingSeconds is { } seconds ? TimeSpan.FromSeconds(seconds) : (TimeSpan?)null,
            requirements.MaxClockSkew);
    }

    // The startup guard judges only each tenant's own profile, so a client with a profile of its own
    // reaches resolution with a value nothing refused.
    [Fact]
    public void AValueAboveTheCeiling_ComesBackBounded()
    {
        var requirements = SecurityProfileRequirements.Resolve(ClientSecurityProfile.Fapi2);

        var resolved = requirements.ClockSkewOrDefault(TimeSpan.FromMinutes(5));

        Assert.Equal(requirements.MaxClockSkew, resolved.Past);
        Assert.Equal(requirements.MaxClockSkew, resolved.Future);
    }

    // The control for AValueAboveTheCeiling_ComesBackBounded.
    [Fact]
    public void WithNoCeiling_TheValueIsUntouched()
    {
        var asked = TimeSpan.FromMinutes(5);

        var resolved = SecurityProfileRequirements
            .Resolve(ClientSecurityProfile.None)
            .ClockSkewOrDefault(asked);

        Assert.Equal(asked, resolved.Past);
        Assert.Equal(asked, resolved.Future);
    }

    // The control for AValueAboveTheCeiling_ComesBackBounded.
    [Fact]
    public void AValueUnderTheCeiling_IsKept()
    {
        var asked = TimeSpan.FromSeconds(5);

        var resolved = SecurityProfileRequirements
            .Resolve(ClientSecurityProfile.Fapi2)
            .ClockSkewOrDefault(asked);

        Assert.Equal(asked, resolved.Past);
        Assert.Equal(asked, resolved.Future);
    }

    [Fact]
    public void TheProfilePrescribesLessThanItPermits()
    {
        var requirements = SecurityProfileRequirements.Resolve(ClientSecurityProfile.Fapi2);

        Assert.True(requirements.DefaultClockSkew.Past < requirements.MaxClockSkew);
        Assert.True(requirements.DefaultClockSkew.Future < requirements.MaxClockSkew);
    }

    // A replay reservation must outlive the loosest client's window: a client held to no profile may
    // sit under a bounding tenant, and the tenant's own profile would leave it replayable in the gap.
    [Theory]
    [InlineData(ClientSecurityProfile.None)]
    [InlineData(ClientSecurityProfile.Fapi2)]
    public void RetentionCoversTheLoosestClientWindow(ClientSecurityProfile tenantProfile)
    {
        var options = new OidcOptions();
        var optedOutClient = new ClientInfo("client-1") { SecurityProfile = ClientSecurityProfile.None };

        var accepted = options.JwtBearer.ResolveClockSkew(
            SecurityProfileRequirements.Resolve(optedOutClient.SecurityProfile ?? tenantProfile)).Past;

        var retained = options.JwtBearer.ClockSkew
                       ?? SecurityProfileRequirements
                           .Resolve(ClientSecurityProfile.None)
                           .DefaultClockSkew.Past;

        Assert.True(
            accepted <= retained,
            $"a reservation kept for {retained} would expire while an assertion is still accepted "
            + $"for {accepted}");
    }

    [Fact]
    public void AValueSet_WinsOverTheProfile()
    {
        var options = new JwtBearerOptions { ClockSkew = TimeSpan.FromSeconds(30) };

        // One number set by a host means it both ways: the asymmetry belongs to the profile's own
        // prescription, not to a value somebody typed.
        Assert.Equal(
            (ClockSkew)TimeSpan.FromSeconds(30),
            options.ResolveClockSkew(SecurityProfileRequirements.Resolve(ClientSecurityProfile.Fapi2)));
    }

    private static List<TenantRefusal> CheckDrift(TimeSpan drift, ClientSecurityProfile profile = ClientSecurityProfile.Fapi2)
        => new ClockSkewCeilingCheck().Check(
            [new TenantDefinition { Id = "acme", Issuer = new Uri("https://auth.example.com"), DefaultSecurityProfile = profile }],
            new OidcOptions { ReplicaClockSkew = drift }).ToList();

    // FAPI 2.0 bounds how far ahead the drift between instances may date a token, as any iat or nbf.
    [Fact]
    public void TheInstanceDriftAboveTheCeiling_Refuses_NamingIt()
    {
        var refusal = Assert.Single(CheckDrift(TimeSpan.FromSeconds(61)));

        Assert.Equal("acme", Assert.Single(refusal.TenantIds));
        Assert.Contains($"{nameof(OidcOptions)}.{nameof(OidcOptions.ReplicaClockSkew)}", refusal.Message);
        Assert.DoesNotContain(nameof(OidcOptions.JwtBearer), refusal.Message);
    }

    // The control for TheInstanceDriftAboveTheCeiling_Refuses_NamingIt.
    [Fact]
    public void TheInstanceDriftAtTheCeilingOrWithNoProfile_Passes()
    {
        Assert.Empty(CheckDrift(TimeSpan.FromSeconds(60)));
        Assert.Empty(CheckDrift(TimeSpan.FromMinutes(10), ClientSecurityProfile.None));
    }
}
