// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Moq;

namespace Abblix.Oidc.Server.AspNetCore.UnitTests;

// For a test about something other than the tenants
internal static class TestTenantAccess
{
    // Also the partition of the tenant's keys
    public const string Main = "main";

    private static readonly TenantContext MainContext = new()
    {
        Tenant = new TenantDefinition { Id = Main, Issuer = new Uri("https://auth.example.com") },
    };

    public static ITenantAccessor UnderMain => Mock.Of<ITenantAccessor>(accessor => accessor.Current == MainContext);
}
