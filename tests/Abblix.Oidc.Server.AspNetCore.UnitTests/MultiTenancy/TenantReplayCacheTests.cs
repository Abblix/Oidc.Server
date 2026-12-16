// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Threading.Tasks;
using Abblix.Jwt.ReplayPrevention;
using Abblix.Oidc.Server.AspNetCore.MultiTenancy;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Xunit;


namespace Abblix.Oidc.Server.AspNetCore.UnitTests.MultiTenancy;

public sealed class TenantReplayCacheTests : IDisposable
{
    public void Dispose() => _provider.Dispose();

    private const string Jti = "client-chosen-jti";

    private readonly ServiceProvider _provider = new ServiceCollection()
        .AddServerStorage()
        .ServeTenants()
        .BuildServiceProvider();

    private IReplayCache Cache => _provider.GetRequiredService<IReplayCache>();

    private DateTimeOffset ExpiresAt => _provider.GetRequiredService<TimeProvider>().GetUtcNow().AddMinutes(5);

    private void Enter(string? tenantId)
    {
        var context = new DefaultHttpContext();
        if (tenantId is not null)
        {
            context.Features.Set(new TenantContext
            {
                Tenant = new TenantDefinition { Id = tenantId, Issuer = new Uri($"https://auth.example.com/tenants/{tenantId}") },
            });
        }

        _provider.GetRequiredService<IHttpContextAccessor>().HttpContext = context;
    }

    [Fact]
    public void TheReplayCacheTheServerResolves_IsKeptPerTenant()
        => Assert.IsType<TenantReplayCache>(Cache);

    // Two tenants' clients can present the same identifier.
    [Fact]
    public async Task AnIdentifierSeenByOneTenant_IsFreshForAnother_AndAReplayForItself()
    {
        var cancellationToken = TestContext.Current.CancellationToken;

        Enter("acme");
        Assert.True(await Cache.TryReserveAsync(Jti, ExpiresAt, cancellationToken));

        Enter("globex");
        Assert.True(await Cache.TryReserveAsync(Jti, ExpiresAt, cancellationToken));

        Enter("acme");
        Assert.False(await Cache.TryReserveAsync(Jti, ExpiresAt, cancellationToken));
    }

    [Fact]
    public async Task AReleaseFreesTheTenantsOwnReservation_AndLeavesTheOthers()
    {
        var cancellationToken = TestContext.Current.CancellationToken;

        Enter("acme");
        Assert.True(await Cache.TryReserveAsync(Jti, ExpiresAt, cancellationToken));
        Enter("globex");
        Assert.True(await Cache.TryReserveAsync(Jti, ExpiresAt, cancellationToken));
        await Cache.ReleaseAsync(Jti, cancellationToken);
        Assert.True(await Cache.TryReserveAsync(Jti, ExpiresAt, cancellationToken));

        Enter("acme");
        Assert.False(await Cache.TryReserveAsync(Jti, ExpiresAt, cancellationToken));
    }

    // A security event token receiver beside the server reserves outside any tenant, apart from every tenant's.
    [Fact]
    public async Task OutsideAnyTenant_ReservationsWork_ApartFromTheTenants()
    {
        var cancellationToken = TestContext.Current.CancellationToken;

        Enter(null);
        Assert.True(await Cache.TryReserveAsync(Jti, ExpiresAt, cancellationToken));
        Assert.False(await Cache.TryReserveAsync(Jti, ExpiresAt, cancellationToken));

        Enter("acme");
        Assert.True(await Cache.TryReserveAsync(Jti, ExpiresAt, cancellationToken));
    }
}
