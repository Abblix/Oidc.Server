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
using Abblix.Oidc.Server.Endpoints.Configuration;
using Abblix.Oidc.Server.Endpoints.DynamicClientManagement.Validation;
using Abblix.Oidc.Server.Features.Tokens.Validation;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Architecture;

// Everything accepted goes through ProfiledJwtValidator, which stamps the algorithms the profile
// admits (FAPI 1.0 Part 2 sections 8.6 and 8.6.1, FAPI 2.0 section 5.4.1).
public class OnlyTheGuardTakesTheValidatorTests
{
    // Besides the guard, the exempt types only read which algorithms the validator supports.
    private static readonly Type[] Exempt =
    [
        typeof(ProfiledJwtValidator),
        typeof(JwtAlgorithmsProvider),
        typeof(BackChannelAuthenticationValidator),
    ];

    private static Type[] TypesTakingTheValidator()
        => typeof(ProfiledJwtValidator).Assembly.GetTypes()
            .Where(type => type
                .GetConstructors(BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance)
                .Any(constructor => constructor.GetParameters()
                    .Any(parameter => parameter.ParameterType == typeof(IJsonWebTokenValidator))))
            .ToArray();

    [Fact]
    public void NoTypeButTheGuard_TakesTheValidator()
    {
        var others = TypesTakingTheValidator().Except(Exempt).Select(type => type.FullName).ToArray();

        Assert.True(others.Length == 0, $"These take IJsonWebTokenValidator past the guard: {string.Join(", ", others)}");
    }

    // Guards against an empty walk passing the test above and against a stale exemption.
    [Fact]
    public void EachExemption_IsATypeTheWalkFinds()
    {
        var found = TypesTakingTheValidator();

        Assert.All(Exempt, type => Assert.Contains(type, found));
    }
}
