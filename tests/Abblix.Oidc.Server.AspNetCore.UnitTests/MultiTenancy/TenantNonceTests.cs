// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Threading.Tasks;
using Abblix.Oidc.Server.AspNetCore.MultiTenancy;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.Nonces;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Xunit;


namespace Abblix.Oidc.Server.AspNetCore.UnitTests.MultiTenancy;

public sealed class TenantNonceTests : IDisposable
{
    private readonly ServiceProvider _provider = new ServiceCollection()
        .AddServerStorage()
        .ServeTenants()
        .BuildServiceProvider();

    public void Dispose() => _provider.Dispose();

    private INonceService Nonces => _provider.GetRequiredService<INonceService>();

    private static TenantDefinition Tenant(string tenantId)
        => new() { Id = tenantId, Issuer = new Uri($"https://auth.example.com/tenants/{tenantId}") };

    // Each tenant signs nonces with its own secret, so one tenant's nonce proves no freshness at another.
    [Fact]
    public async Task ANonceIssuedByOneTenant_FailsAtAnother_AndHoldsAtItsOwn()
    {
        var cancellationToken = TestContext.Current.CancellationToken;

        var nonce = await Nonces.IssueAsync(Tenant("acme"), cancellationToken);

        Assert.Equal(
            NonceValidationFailure.BadSignature,
            await Nonces.ValidateAsync(Tenant("globex"), nonce, cancellationToken));
        Assert.Null(await Nonces.ValidateAsync(Tenant("acme"), nonce, cancellationToken));
    }
}
