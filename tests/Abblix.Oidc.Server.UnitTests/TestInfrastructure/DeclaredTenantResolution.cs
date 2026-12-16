// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Linq;
using System.Threading;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace Abblix.Oidc.Server.UnitTests.TestInfrastructure;

// Resolves every call to the one declared tenant, as tenant resolution does for a request at its issuer
internal static class DeclaredTenantResolution
{
    // Taken from the catalog, as the license counts a tenant by its id only where the server's own catalog serves it:
    // read from the settings first, it is counted by its issuer and takes a place of its own
    public static IServiceCollection ResolveToTheDeclaredTenant(this IServiceCollection services)
        => services.AddSingleton<ITenantAccessor>(serviceProvider => new Declared(
            serviceProvider.GetRequiredService<IOptions<OidcOptions>>(),
            serviceProvider.GetRequiredService<ITenantCatalog>()));

    private sealed class Declared(IOptions<OidcOptions> options, ITenantCatalog catalog) : ITenantAccessor
    {
        private readonly Lazy<TenantDefinition> _served = new(() =>
        {
            var declared = options.Value.Tenants.Single();
            return catalog.FindByIdAsync(declared.Id, CancellationToken.None).AsTask().GetAwaiter().GetResult()
                ?? throw new InvalidOperationException($"The catalog serves no tenant '{declared.Id}'.");
        });

        public TenantContext Current => new() { Tenant = _served.Value };
    }
}
