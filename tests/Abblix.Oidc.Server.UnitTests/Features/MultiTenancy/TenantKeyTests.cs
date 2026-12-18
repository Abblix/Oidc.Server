// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.MultiTenancy;

public class TenantKeyTests
{
    private static TenantDefinition Tenant(string id, string generation = "") => new()
    {
        Id = id,
        Issuer = new Uri("https://auth.example.com"),
        Generation = generation,
    };

    [Theory]
    [InlineData("acme", "", "tenant:acme:code")]
    [InlineData("acme-eu_1", "", "tenant:acme-eu_1:code")]
    [InlineData("acme", "2f9c", "tenant:acme~2f9c:code")]
    public void AKey_NamesTheTenantAndItsGeneration(string id, string generation, string expected)
        => Assert.Equal(expected, TenantKey.Of(Tenant(id, generation), "code"));

    // A host's own catalog runs none of the server's checks, and such a tenant could read another's entries:
    // tenant a:b with key x is what tenant a wrote under b:x
    [Theory]
    [InlineData("a:b", "")]
    [InlineData("acme~2", "")]
    [InlineData("acme.eu", "")]
    [InlineData("acme eu", "")]
    [InlineData("münchen", "")]
    [InlineData("acme", "2:x")]
    [InlineData("acme", "2~x")]
    public void ATenantThatCannotNameItsSpace_BuildsNoKey(string id, string generation)
        => Assert.Throws<InvalidOperationException>(() => TenantKey.Of(Tenant(id, generation), "x"));

    // A code or refresh token issued before a removal must not be redeemed by whoever holds the id next
    [Fact]
    public void ATenantCreatedAgainUnderAnId_KeysNothingTheFormerOneStored()
        => Assert.NotEqual(TenantKey.Of(Tenant("acme", "1"), "code"), TenantKey.Of(Tenant("acme", "2"), "code"));

    [Fact]
    public void AGeneration_DoesNotRunIntoTheKeyOfATenantWithoutOne()
        => Assert.NotEqual(TenantKey.Of(Tenant("acme"), "4:code:x"), TenantKey.Of(Tenant("acme", "code"), "x"));
}
