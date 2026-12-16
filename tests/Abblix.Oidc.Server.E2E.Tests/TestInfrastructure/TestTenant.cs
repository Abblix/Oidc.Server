// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server


using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.Tokens.Revocation;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;

// For a test calling the server's services itself: outside a request nothing resolves the tenant.
public static class TestTenant
{
    // Synchronous on purpose: a scope entered inside an async method ends for its caller when the method returns.
    public static TenantScope Enter(IServiceProvider services) => TenantScope.Enter(Of(services));

    public static TenantDefinition Of(IServiceProvider services)
        => services.GetRequiredService<IOptions<OidcOptions>>().Value.Tenants.Single(
            tenant => tenant.Id == TestTenantSettings.TenantId);

    // Uses the shared host's issuer and id, because the license counts tenants across the process.
    public static void ServeOn(OidcOptions options, params JsonWebKey[] signingKeys)
        => options.Tenants.Add(new TenantDefinition
        {
            Id = TestTenantSettings.TenantId,
            Issuer = TestConstants.IssuerUri,
            SigningKeys = signingKeys,
        });
}
