// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.MinimalApi.UnitTests;
using Xunit;

namespace Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;

// The whole set of parameters is compared, so an added one fails as a missing one does.
internal static class ChallengeAssert
{
    // A null value means the wording is not compared, though the parameter must be present and not empty.
    public static void Carries(
        ChallengeReader.Challenge challenge,
        string scheme,
        params (string Name, string? Value)[] expected)
    {
        Assert.Equal(scheme, challenge.Scheme);
        Assert.Equal(
            expected.Select(parameter => parameter.Name).Order(StringComparer.Ordinal),
            challenge.Parameters.Keys.Order(StringComparer.Ordinal));

        foreach (var (name, value) in expected)
        {
            if (value is null)
                Assert.False(string.IsNullOrEmpty(challenge.Parameters[name]), $"{name} is empty");
            else
                Assert.Equal(value, challenge.Parameters[name]);
        }
    }
}
