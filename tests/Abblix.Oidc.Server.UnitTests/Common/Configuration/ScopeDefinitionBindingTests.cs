// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Collections.Generic;
using Abblix.Oidc.Server.Common.Constants;
using Microsoft.Extensions.Configuration;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Common.Configuration;

// The binder builds a positional record through its constructor and silently drops an element whose
// collection parameter is absent or empty, so ScopeDefinition needs a parameterless constructor.
public class ScopeDefinitionBindingTests
{
    [Fact]
    public void Bind_ScopeWithoutClaimTypes_IsNotDropped()
    {
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Scopes:0:Scope"] = "orders",
                ["Scopes:0:ClaimTypes:0"] = "address_city",
                ["Scopes:1:Scope"] = "basket",
                // Scopes:1:ClaimTypes deliberately absent
                ["Scopes:2:Scope"] = "webhooks",
                ["Scopes:2:ClaimTypes"] = "",
            })
            .Build();

        var scopes = configuration.GetSection("Scopes").Get<ScopeDefinition[]>();

        Assert.NotNull(scopes);
        Assert.Collection(
            scopes,
            orders =>
            {
                Assert.Equal("orders", orders.Scope);
                Assert.Equal(["address_city"], orders.ClaimTypes);
            },
            basket =>
            {
                Assert.Equal("basket", basket.Scope);
                Assert.Empty(basket.ClaimTypes);
            },
            webhooks =>
            {
                Assert.Equal("webhooks", webhooks.Scope);
                Assert.Empty(webhooks.ClaimTypes);
            });
    }

    // Call sites build definitions as new("scope", "claim"), so that shape must keep compiling.
    [Fact]
    public void PositionalConstruction_AndDeconstruction_KeepWorking()
    {
        var (scope, claimTypes) = new ScopeDefinition("orders", "address_city", "last_name");

        Assert.Equal("orders", scope);
        Assert.Equal(["address_city", "last_name"], claimTypes);
    }
}
