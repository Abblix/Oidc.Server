// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Collections.Generic;
using Abblix.Jwt;
using System.Linq;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ClientInformation;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.ClientInformation;

public class StrictestRequirementsTests
{
    // Walks every property, not only booleans, so a new control of any shape fails until its strict value
    // is decided.
    [Fact]
    public void EveryControl_CarriesItsStrictestValue()
    {
        var wrong = Controls()
            .Where(control => !Equals(
                control.GetValue(SecurityProfileRequirements.StrictestRequirements),
                StrictestValue(control.Name)))
            .Select(control => control.Name)
            .ToArray();

        Assert.True(
            wrong.Length == 0,
            $"the strictest bundle leaves a control undemanded: {string.Join(", ", wrong)}");
    }

    // Stated apart from the table, so deleting its entry cannot quietly turn this control into a demanded one.
    [Fact]
    public void TheRelaxingFlag_IsNotSet()
    {
        Assert.False(SecurityProfileRequirements.StrictestRequirements.ForbidRefreshTokenRotation);
    }

    [Fact]
    public void AnUndefinedProfile_ResolvesToIt()
    {
        Assert.Same(
            SecurityProfileRequirements.StrictestRequirements,
            SecurityProfileRequirements.Resolve((ClientSecurityProfile)int.MaxValue));
    }

    private static readonly Dictionary<string, object?> StrictestValues = new()
    {
        // The one flag that REMOVES a control, so demanding it would weaken the bundle.
        [nameof(SecurityProfileRequirements.ForbidRefreshTokenRotation)] = false,

        // The tightest bound and the tightest tolerance this type knows of.
        [nameof(SecurityProfileRequirements.MaxClockSkew)] = ClockSkew.Fapi2Ceiling,
        [nameof(SecurityProfileRequirements.DefaultClockSkew)] = ClockSkew.Fapi2,
        [nameof(SecurityProfileRequirements.MaxRequestObjectLifetime)] = SecurityProfileRequirements.FapiRequestObjectLifetime,

        // The fewest JARM modes a profile admits, compared by identity: the bundle holds the shared set
        [nameof(SecurityProfileRequirements.SignedAuthorizationResponseModes)] =
            SecurityProfileRequirements.LiteralJwtResponseMode,
    };

    private static object StrictestValue(string control)
        => StrictestValues.TryGetValue(control, out var expected) ? expected! : Demanded;

    private const bool Demanded = true;

    private static System.Reflection.PropertyInfo[] Controls()
        => typeof(SecurityProfileRequirements).GetProperties();

    // A filter matching nothing would pass the walk vacuously.
    [Fact]
    public void TheControlsAreFound()
    {
        Assert.NotEmpty(Controls());
    }

    [Fact]
    public void TheTableNamesOnlyRealControls()
    {
        var names = Controls().Select(control => control.Name).ToHashSet();

        Assert.All(StrictestValues.Keys, name => Assert.Contains(name, names));
    }
}
