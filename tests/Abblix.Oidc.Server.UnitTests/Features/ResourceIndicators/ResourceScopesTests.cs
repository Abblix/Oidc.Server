// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ResourceIndicators;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.ResourceIndicators;

// RFC 8707 section 2.2: a token keeps the scopes of the resources it names and those no resource declares
public class ResourceScopesTests
{
    private static readonly Uri Orders = new("https://api.example.com/orders");
    private static readonly Uri Payments = new("https://api.example.com/payments");

    private static readonly ResourceDefinition[] Declared =
    [
        new(Orders, new ScopeDefinition("orders.read"), new ScopeDefinition("shared.read")),
        new(Payments, new ScopeDefinition("payments.read"), new ScopeDefinition("shared.read")),
    ];

    private static string[] Narrowed(Uri[] resources, params string[] scope)
        => new AuthorizationContext("client", scope, null, resources)
            .NarrowedToItsResources(new TestIssuer { Resources = Declared }.ToTenant())
            .Scope;

    [Fact]
    public void AScopeOfAResourceTheTokenDoesNotName_IsDropped()
        => Assert.Equal(
            [Scopes.OpenId, "orders.read"],
            Narrowed([Orders], Scopes.OpenId, "orders.read", "payments.read"));

    [Fact]
    public void ATokenNamingBothResources_KeepsTheScopesOfBoth()
        => Assert.Equal(
            ["orders.read", "payments.read"],
            Narrowed([Orders, Payments], "orders.read", "payments.read"));

    [Fact]
    public void AScopeOfTwoResources_StaysOnATokenNamingOneOfThem()
        => Assert.Equal(["shared.read"], Narrowed([Payments], "shared.read"));

    [Fact]
    public void ATokenNamingNoResource_KeepsOnlyTheScopesNoResourceDeclares()
        => Assert.Equal([Scopes.OpenId], Narrowed([], Scopes.OpenId, "orders.read"));

    [Theory]
    [InlineData("https://api.example.com/payments", true)]
    [InlineData("https://api.example.com/unknown", false)]
    [InlineData("payments-api", false)]
    public void AnAudienceEqualToADeclaredResource_AddressesItAlone(string audience, bool kept)
    {
        var context = new AuthorizationContext("client", ["orders.read", "payments.read"], null)
        {
            Audiences = [audience],
        };

        var narrowed = context.NarrowedToItsResources(new TestIssuer { Resources = Declared }.ToTenant()).Scope;

        Assert.Equal(kept ? ["payments.read"] : [], narrowed);
    }

    [Fact]
    public void ATenantDeclaringNoResources_LeavesTheScopeAlone()
    {
        var context = new AuthorizationContext("client", ["orders.read"], null, [Orders]);

        Assert.Equal(["orders.read"], context.NarrowedToItsResources(SingleIssuer.Tenant).Scope);
    }
}
