// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Linq;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.DPoP;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.DPoP;

// RFC 9449 section 7.1: the challenge names accepted algorithms (algs), narrowed by the security profile
// (FAPI 1.0 Part 2 section 8.6, FAPI 2.0 section 5.4.1)
public class DPoPAlgorithmsTests
{
    [Fact]
    public void ARefusalNamingTheClientsAlgorithms_IsAdvertisedWithThem()
    {
        var error = new InvalidDPoPProofError("refused") { DPoPAlgorithmsAdmitted = [SigningAlgorithms.ES256] };

        Assert.Equal([SigningAlgorithms.ES256], DPoPAlgorithms.Advertised(error, SingleIssuer.Tenant));
    }

    // FAPI 1.0 Advanced refuses DPoP altogether (Part 2 section 8.2), so it advertises none
    [Theory]
    [InlineData(ClientSecurityProfile.Fapi2, new[] { SigningAlgorithms.ES256, SigningAlgorithms.PS256 })]
    [InlineData(ClientSecurityProfile.Fapi1Advanced, new string[0])]
    [InlineData(ClientSecurityProfile.None, null)]
    public void AnyOtherRefusal_IsAdvertisedWithTheTenantsAlgorithms(ClientSecurityProfile profile, string[]? expected)
    {
        var tenant = new TestIssuer { DefaultSecurityProfile = profile }.ToTenant();

        var advertised = DPoPAlgorithms.Advertised(new OidcError(ErrorCodes.InvalidToken, "refused"), tenant);

        Assert.Equal(
            expected ?? DPoPAlgorithms.Allowed.Order(StringComparer.Ordinal).ToArray(),
            advertised.Order(StringComparer.Ordinal).ToArray());
    }
}
