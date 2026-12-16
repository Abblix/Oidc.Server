// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.ResourceIndicators;
using Microsoft.Extensions.Options;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.ResourceIndicators;

public class ResourceInferenceTests
{
    private const string OrdersRead = "orders.read";
    private const string BillingRead = "billing.read";
    private const string Shared = "shared.read";

    private static readonly Uri Orders = new("https://orders.example.com");
    private static readonly Uri Billing = new("https://billing.example.com");

    private static TenantDefinition Tenant(bool infer) => new TestIssuer
        {
            InferResourceFromScope = infer,
            Resources =
            [
                new ResourceDefinition(Orders, new ScopeDefinition(OrdersRead), new ScopeDefinition(Shared)),
                new ResourceDefinition(Billing, new ScopeDefinition(BillingRead), new ScopeDefinition(Shared)),
            ],
        }.ToTenant();

    [Fact]
    public void ScopesReferringToOneResource_InferIt()
    {
        Assert.True(ResourceInference.TryInfer(Tenant(infer: true), [Scopes.OpenId, OrdersRead], out var resource, out _));
        Assert.Equal(Orders, resource);
    }

    [Fact]
    public void ScopesNoResourceDeclares_InferNothing()
    {
        Assert.True(ResourceInference.TryInfer(Tenant(infer: true), [Scopes.OpenId, Scopes.Profile], out var resource, out _));
        Assert.Null(resource);
    }

    // RFC 9068 section 3: scopes referring to different resources are refused, one scope declared by two included
    [Theory]
    [InlineData(OrdersRead, BillingRead)]
    [InlineData(Shared, Shared)]
    public void ScopesReferringToSeveralResources_AreRefused(string first, string second)
    {
        Assert.False(ResourceInference.TryInfer(Tenant(infer: true), [first, second], out var resource, out var errorDescription));
        Assert.Null(resource);
        Assert.NotNull(errorDescription);
    }

    [Theory]
    [InlineData(OrdersRead)]
    [InlineData(Shared)]
    public void InferenceOff_InfersNothing(string scope)
    {
        Assert.True(ResourceInference.TryInfer(Tenant(infer: false), [scope], out var resource, out _));
        Assert.Null(resource);
    }
}
