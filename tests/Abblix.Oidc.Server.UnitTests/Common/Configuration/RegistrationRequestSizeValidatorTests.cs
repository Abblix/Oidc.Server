// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common.Configuration;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Common.Configuration;

// Neither host reports a bad limit as configuration: MVC answers 413 to every registration and
// minimal API 500, which reads as a broken endpoint.
public class RegistrationRequestSizeValidatorTests
{
    private static readonly RegistrationRequestSizeValidator Validator = new();

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(long.MinValue)]
    public void A_non_positive_limit_is_refused(long limit)
    {
        var result = Validator.Validate(null, new OidcOptions { MaxRegistrationRequestSize = limit });

        Assert.True(result.Failed);
        Assert.Contains(nameof(OidcOptions.MaxRegistrationRequestSize), result.FailureMessage);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(128 * 1024)]
    [InlineData(long.MaxValue)]
    public void A_positive_limit_is_accepted(long limit)
    {
        var result = Validator.Validate(null, new OidcOptions { MaxRegistrationRequestSize = limit });

        Assert.True(result.Succeeded);
    }

    // A cleared limit is the only way to say the body is bounded elsewhere; every number is a bound.
    [Fact]
    public void A_cleared_limit_is_accepted()
    {
        var result = Validator.Validate(null, new OidcOptions { MaxRegistrationRequestSize = null });

        Assert.True(result.Succeeded);
    }

    // The default and the validator are written apart, and nothing else makes them agree.
    [Fact]
    public void The_shipped_default_is_accepted()
    {
        var result = Validator.Validate(null, new OidcOptions());

        Assert.True(result.Succeeded);
    }
}
