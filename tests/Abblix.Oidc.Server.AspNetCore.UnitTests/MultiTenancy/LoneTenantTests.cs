// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Linq;
using Abblix.Oidc.Server.AspNetCore.MultiTenancy;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Abblix.Oidc.Server.AspNetCore.UnitTests.MultiTenancy;

// Several tenants need UseMultiTenancy() even each at its host's root: a request is matched by its address.
public class LoneTenantTests
{
    [Theory]
    [InlineData(true, "https://auth.example.com")]
    [InlineData(false, "https://auth.example.com/tenants/acme")]
    [InlineData(false, "https://auth.example.com", "https://login.example.com")]
    public void TheCallIsNeeded_UnlessOneTenantIsAtTheRoot(bool servedWithoutTheCall, params string[] issuers)
    {
        using var services = new ServiceCollection()
            .AddServerStorage()
            .ServeTenants(options => options.Tenants.AddRange(issuers.Select((issuer, index) => new TenantDefinition
            {
                Id = $"tenant{index}",
                Issuer = new Uri(issuer),
            })))
            .BuildServiceProvider();

        var lone = services.GetRequiredService<LoneTenant>();

        Assert.Equal(servedWithoutTheCall, lone.WhyTheCallIsNeeded is null);
    }
}
