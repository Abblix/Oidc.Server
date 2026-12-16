// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Collections.Generic;
using System.Threading;
using Abblix.Jwt.ExternalKeys;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.Issuer;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.PairwiseIdentifiers;
using Abblix.Oidc.Server.Features.ResourceIndicators;
using Abblix.Oidc.Server.Features.ScopeManagement;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Microsoft.Extensions.Options;
using Moq;

namespace Abblix.Oidc.Server.UnitTests;

// Built from the TestIssuer settings, read at each use as a reload of the tenant would be
internal static class SingleIssuer
{
    private static readonly TestIssuer Default = new();

    public static TenantDefinition Tenant => Default.ToTenant();

    public static ITenantAccessor Accessor => AccessorOf(() => Default);

    public static ITenantAccessor AccessorOf(TestIssuer issuer) => AccessorOf(() => issuer);

    public static ITenantAccessor AccessorOf(IOptions<TestIssuer> issuer) => AccessorOf(() => issuer.Value);

    public static ITenantAccessor AccessorOf(IOptionsMonitor<TestIssuer> issuer) => AccessorOf(() => issuer.CurrentValue);

    // The definition is built again at each question, so a changed setting is served as a changed definition would be
    public static ITenantAccessor AccessorOf(Func<TestIssuer> current) => new CurrentTenant(current);

    // The license vouches for the server's own catalog and counts its tenant by id, so all servers a run builds take
    // one place between them
    public static ITenantCatalog LicensedCatalog => Licensed;

    // The license cannot vouch for a tenant a host's own catalog resolved, and counts it by the issuer each token names
    public static ITenantCatalog HostCatalog { get; } = Mock.Of<ITenantCatalog>();

    public static ScopeManager ScopeManager() => new(LocalOf<Dictionary<string, ScopeDefinition>>());

    public static ResourceManager ResourceManager() => new(LocalOf<Dictionary<Uri, ResourceDefinition>>());

    public static ISubjectTypeConverter SubjectTypes() => new IssuerSubjectTypeConverter(LocalOf<SubjectTypeConverter>());

    public static IIssuerLocal<T> LocalOf<T>() where T : class => new TenantIssuerLocal<T>(Catalog);

    // Over a store listing no tenant, so what is built from a tenant comes from the definition a test holds
    public static ITenantCatalog Catalog { get; } = new ServedTenants().Catalog;

    private static readonly ITenantCatalog Licensed = ServingTheTenant();

    private static StoreTenantCatalog ServingTheTenant()
    {
        var tenants = new ServedTenants();
        tenants.ServeAsync(Default.ToTenant(), CancellationToken.None).GetAwaiter().GetResult();
        return tenants.Catalog;
    }

    private sealed class CurrentTenant(Func<TestIssuer> current) : ITenantAccessor
    {
        public TenantContext Current => new() { Tenant = current().ToTenant() };
    }
}
