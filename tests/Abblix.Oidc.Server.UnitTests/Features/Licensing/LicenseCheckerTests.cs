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
using System.Threading.Tasks;

using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Licensing;

using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.Licensing;

public class LicenseCheckerTests
{
    private static void AddTestLicense()
    {
        LicenseChecker.AddLicense(new License
        {
            ClientLimit = null,
            IssuerLimit = null,
            NotBefore = DateTimeOffset.MinValue,
            ExpiresAt = DateTimeOffset.MaxValue
        });
    }


    [Fact]
    public void CheckLicense_WithoutClientLimit_AllowsClients()
    {
        // Static state in LicenseChecker accumulates across tests; register a permissive test fixture so this
        // positive-path assertion is meaningful regardless of state.
        AddTestLicense();

        var uniquePrefix = Guid.NewGuid().ToString("N")[..8];

        Assert.Equal(TestLicense.Issuer, LicenseChecker.CheckLicense(
            TestLicense.Issuer, SingleIssuer.Tenant, SingleIssuer.LicensedCatalog, $"{uniquePrefix}-test-client-1"));
        Assert.Equal(TestLicense.Issuer, LicenseChecker.CheckLicense(
            TestLicense.Issuer, SingleIssuer.Tenant, SingleIssuer.LicensedCatalog, $"{uniquePrefix}-test-client-2"));
    }

    [Fact]
    public void CheckLicense_SameClientMultipleTimes_AllowsRepeatedAccess()
    {
        AddTestLicense();
        var clientId = $"test-client-repeated-{Guid.NewGuid()}";

        LicenseChecker.CheckLicense(TestLicense.Issuer, SingleIssuer.Tenant, SingleIssuer.LicensedCatalog, clientId);

        Assert.Equal(TestLicense.Issuer, LicenseChecker.CheckLicense(
            TestLicense.Issuer, SingleIssuer.Tenant, SingleIssuer.LicensedCatalog, clientId));
    }

    [Fact]
    public void CheckLicense_UnlimitedLicense_AllowsAllClients()
    {
        LicenseChecker.AddLicense(new License
        {
            ClientLimit = null,
            NotBefore = TimeProvider.System.GetUtcNow().AddMinutes(-10),
            ExpiresAt = TimeProvider.System.GetUtcNow().AddMinutes(10)
        });
        var uniquePrefix = Guid.NewGuid().ToString("N")[..8];

        for (var i = 1; i <= 10; i++)
        {
            Assert.Equal(TestLicense.Issuer, LicenseChecker.CheckLicense(
                TestLicense.Issuer, SingleIssuer.Tenant, SingleIssuer.LicensedCatalog, $"{uniquePrefix}-unlimited-{i}"));
        }
    }

    // No issuer-limit case here: the checker keeps what it has seen in process-wide statics every test writes to
}
