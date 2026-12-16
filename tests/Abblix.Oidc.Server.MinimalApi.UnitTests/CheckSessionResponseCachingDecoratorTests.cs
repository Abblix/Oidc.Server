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
using System.Threading.Tasks;
using Abblix.Oidc.Server.AspNetCore.SessionManagement;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Endpoints.CheckSession.Interfaces;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.MinimalApi.Features.SessionManagement;
using Abblix.Oidc.Server.AspNetCore.Formatters;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Xunit;

namespace Abblix.Oidc.Server.MinimalApi.UnitTests;

public class CheckSessionResponseCachingDecoratorTests
{
    // Release drops the page, so a tenant gone for good leaves none in memory and one created again under its
    // id gets a page of its own.
    [Fact]
    public async Task APageCachedForATenant_IsFormattedAgainOnceTheTenantIsReleased()
    {
        var ct = TestContext.Current.CancellationToken;
        var store = new ListedTenants(
            new StoredTenant(
                new TenantDefinition { Id = "acme", Issuer = new Uri("https://auth.example.com"), Generation = "g1" },
                "1"));
        var clock = new FakeTimeProvider();
        var catalog = new StoreTenantCatalog(
            NullLogger<StoreTenantCatalog>.Instance,
            store,
            [new TenantDefinitionsCheck()],
            [],
            [],
            Options.Create(new OidcOptions()),
            clock);
        await catalog.RefreshAsync(ct);
        var served = new TenantContext { Tenant = (await catalog.FindByIdAsync("acme", ct))! };
        var inner = new CountingFormatter();
        var decorator = new CheckSessionResponseCachingDecorator(
            inner,
            new CheckSessionResponseCache<IResult>(Options.Create(new MemoryCacheOptions())),
            new ServedAt(served),
            catalog);
        var response = new CheckSessionResponse("<html/>", "check-session");

        await decorator.FormatResponseAsync(response);
        await decorator.FormatResponseAsync(response);
        Assert.Equal(1, inner.Formatted);

        store.Listed.Clear();
        await catalog.RefreshAsync(ct);
        clock.Advance(new OidcOptions().RefreshTenantsEvery);
        await catalog.RefreshAsync(ct);

        await decorator.FormatResponseAsync(response);
        Assert.Equal(2, inner.Formatted);
    }

    private sealed class ListedTenants(params StoredTenant[] listed) : ITenantStore
    {
        public List<StoredTenant> Listed { get; } = [.. listed];

        public Task<IReadOnlyCollection<StoredTenant>> ListAsync(CancellationToken cancellationToken)
            => Task.FromResult<IReadOnlyCollection<StoredTenant>>(Listed.ToArray());
    }

    private sealed class ServedAt(TenantContext served) : ITenantAccessor
    {
        public TenantContext Current => served;
    }

    private sealed class CountingFormatter : ICheckSessionResponseFormatter<IResult>
    {
        public int Formatted { get; private set; }

        public Task<IResult> FormatResponseAsync(CheckSessionResponse response)
        {
            Formatted++;
            return Task.FromResult(Results.Content(response.HtmlContent));
        }
    }
}
