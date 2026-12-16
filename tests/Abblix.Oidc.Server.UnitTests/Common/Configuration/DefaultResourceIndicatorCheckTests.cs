// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Collections.Generic;
using System.Linq;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Common.Configuration;

public class DefaultResourceIndicatorCheckTests
{
    private static readonly Uri Api = new("https://api.example.com");

    private readonly DefaultResourceIndicatorCheck _check = new();

    private List<TenantRefusal> RefusalsOf(Uri? defaultResource, ResourceDefinition[]? resources)
        => _check.Check(
            [
                new TenantDefinition
                {
                    Id = "acme",
                    Issuer = new Uri("https://auth.example.com"),
                    Resources = resources,
                    DefaultResourceIndicator = defaultResource,
                },
            ],
            new OidcOptions()).ToList();

    [Fact]
    public void Check_NoDefaultStated_Passes()
    {
        var tenant = new TenantDefinition { Id = "acme", Issuer = new Uri("https://auth.example.com") };

        Assert.Null(tenant.DefaultResourceIndicator);
        Assert.Empty(_check.Check([tenant], new OidcOptions()));
    }

    [Fact]
    public void Check_DefaultNamesARegisteredResource_Passes()
    {
        Assert.Empty(RefusalsOf(Api, [new ResourceDefinition(Api)]));
    }

    // RFC 8707 section 2 requires an absolute URI.
    [Fact]
    public void Check_RelativeUri_Refuses()
    {
        var refusals = RefusalsOf(new Uri("/api", UriKind.Relative), [new ResourceDefinition(Api)]);

        var refusal = Assert.Single(refusals);
        Assert.Equal("acme", Assert.Single(refusal.TenantIds));
        Assert.Contains("absolute URI", refusal.Message);
    }

    // A request naming an unregistered resource is refused as invalid_target, so a default naming
    // one would make the two paths disagree about one value.
    [Fact]
    public void Check_DefaultNotAmongRegisteredResources_Refuses()
    {
        var refusals = RefusalsOf(Api, [new ResourceDefinition(new Uri("https://orders.example.com"))]);

        Assert.Contains(refusals, refusal => refusal.Message.Contains(nameof(TenantDefinition.Resources)));
    }

    [Fact]
    public void Check_DefaultWithNoResourcesRegistered_Refuses()
    {
        Assert.NotEmpty(RefusalsOf(Api, null));
    }
}
