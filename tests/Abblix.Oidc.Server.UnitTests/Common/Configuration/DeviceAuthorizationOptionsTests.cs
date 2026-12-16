// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using Abblix.Oidc.Server.Common.Configuration;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Common.Configuration;

// RFC 8628 Section 5.2: the device code is never shown to the user, so a very high entropy code
// SHOULD be used; a shorter one is rejected rather than silently issued.
public class DeviceAuthorizationOptionsTests
{
    [Theory]
    [InlineData(8)]
    [InlineData(15)]
    public void DeviceCodeLength_BelowEntropyFloor_Throws(int lengthInBytes)
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => CreateOptions(lengthInBytes));
    }

    [Theory]
    [InlineData(16)]
    [InlineData(32)]
    public void DeviceCodeLength_AtOrAboveEntropyFloor_IsAccepted(int lengthInBytes)
    {
        var options = CreateOptions(lengthInBytes);

        Assert.Equal(lengthInBytes, options.DeviceCodeLength);
    }

    // The user authenticates on the verification page, so an absolute address of it must use TLS.
    [Fact]
    public void AnAbsoluteVerificationUri_WithoutTls_IsRefused()
        => Assert.Throws<ArgumentException>(() => CreateOptions(32).VerificationUri = new Uri("http://auth.example.com/device"));

    // A relative one names a page under the issuer, so each tenant's users reach a page of their own.
    [Fact]
    public void ARelativeVerificationUri_IsAccepted()
    {
        var options = CreateOptions(32);

        options.VerificationUri = new Uri("device", UriKind.Relative);

        Assert.Equal(new Uri("device", UriKind.Relative), options.VerificationUri);
    }

    // A page leaving the issuer's path is not the issuer's and resolves no tenant under multi-tenancy.
    [Theory]
    [InlineData("/device")]
    [InlineData("../device")]
    [InlineData("pages/../../device")]
    [InlineData("//elsewhere.example.com/device")]
    public void ARelativeVerificationUriLeavingTheIssuer_IsRefused(string relative)
        => Assert.Throws<ArgumentException>(
            () => CreateOptions(32).VerificationUri = new Uri(relative, UriKind.Relative));

    [Theory]
    [InlineData("device")]
    [InlineData("device/activate")]
    [InlineData("pages/../device")]
    public void ARelativeVerificationUriUnderTheIssuer_IsAccepted(string relative)
    {
        var options = CreateOptions(32);

        options.VerificationUri = new Uri(relative, UriKind.Relative);

        Assert.Equal(relative, options.VerificationUri.OriginalString);
    }

    private static DeviceAuthorizationOptions CreateOptions(int deviceCodeLength) => new()
    {
        CodeLifetime = TimeSpan.FromMinutes(5),
        PollingInterval = TimeSpan.FromSeconds(5),
        DeviceCodeLength = deviceCodeLength,
        UserCodeLength = 8,
        VerificationUri = new Uri("https://auth.example.com/device"),
    };
}
