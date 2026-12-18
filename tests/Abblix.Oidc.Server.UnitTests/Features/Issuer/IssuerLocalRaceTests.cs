// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Threading;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Features.Issuer;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Xunit;


namespace Abblix.Oidc.Server.UnitTests.Features.Issuer;

// Two values would lose what one caller wrote into its own, such as a client registered on that request.
public class IssuerLocalRaceTests
{
    [Fact]
    public async Task UnderATenant_TwoFirstCallers_ShareOneValue()
    {
        var local = new TenantIssuerLocal<object>(new NoCatalog());

        var (first, second) = await BuildAtOnceAsync(local);

        Assert.Same(first, second);
        Assert.Same(first, local.GetOrCreate(Acme, null, () => new object()));
    }

    private static async Task<(object First, object Second)> BuildAtOnceAsync(IIssuerLocal<object> local)
    {
        using var bothBuilding = new Barrier(2);
        object Build()
        {
            bothBuilding.SignalAndWait(TimeSpan.FromSeconds(10));
            return new object();
        }

        var first = Task.Run(() => local.GetOrCreate(Acme, null, Build));
        var second = Task.Run(() => local.GetOrCreate(Acme, null, Build));
        return (await first, await second);
    }

    private sealed class NoCatalog : ITenantCatalog
    {
        public ValueTask<TenantDefinition?> FindByIdAsync(string tenantId, CancellationToken cancellationToken)
            => ValueTask.FromResult<TenantDefinition?>(null);

        public ValueTask<TenantDefinition?> FindByAddressAsync(
            string host,
            string path,
            CancellationToken cancellationToken)
            => ValueTask.FromResult<TenantDefinition?>(null);
    }

    private static readonly TenantDefinition Acme =
        new() { Id = "acme", Issuer = new Uri("https://auth.example.com/tenants/acme") };
}
