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

public class SecretLengthOptionsValidatorTests
{
    private readonly SecretLengthOptionsValidator _validator = new();

    [Fact]
    public void Validate_DefaultOptions_Succeeds()
    {
        var result = _validator.Validate(null, new OidcOptions());

        Assert.True(result.Succeeded, string.Join("; ", result.Failures ?? []));
    }

    // The floor is the HS256 HMAC key size of RFC 7518 section 3.2.
    [Fact]
    public void Validate_ClientSecretBelowFloor_Fails()
    {
        var options = new OidcOptions
        {
            NewClientOptions = new NewClientOptions
            {
                ClientSecret = new ClientSecretOptions
                {
                    Length = SecretLengthOptionsValidator.MinimumClientSecretLength - 1,
                },
            },
        };

        var result = _validator.Validate(null, options);

        Assert.True(result.Failed);
        Assert.Contains(result.Failures, f => f.Contains("ClientSecret"));
    }

    [Fact]
    public void Validate_AuthorizationCodeBelowFloor_Fails()
    {
        var options = new OidcOptions
        {
            AuthorizationCodeLength = SecretLengthOptionsValidator.MinimumRandomSecretLength - 1,
        };

        var result = _validator.Validate(null, options);

        Assert.True(result.Failed);
        Assert.Contains(result.Failures, f => f.Contains(nameof(OidcOptions.AuthorizationCodeLength)));
    }
}
