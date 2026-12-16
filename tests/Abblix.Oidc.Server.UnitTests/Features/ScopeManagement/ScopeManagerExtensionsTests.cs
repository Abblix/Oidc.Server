// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Linq;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ScopeManagement;
using Microsoft.Extensions.Options;
using Xunit;
using Abblix.Oidc.Server.Features.MultiTenancy;

namespace Abblix.Oidc.Server.UnitTests.Features.ScopeManagement;

public class ScopeManagerExtensionsTests
{
    private readonly IScopeManager _scopeManager;
    private readonly TenantDefinition _tenant;

    public ScopeManagerExtensionsTests()
    {
        var customScopes = new[]
        {
            new ScopeDefinition("custom:read", "read_claim"),
            new ScopeDefinition("custom:write", "write_claim")
        };

        var options = Options.Create(new TestIssuer { Scopes = customScopes });
        _scopeManager = SingleIssuer.ScopeManager();
        _tenant = options.Value.ToTenant();
    }

    [Fact]
    public void Validate_WithStandardScopes_ShouldSucceed()
    {
        var scopes = new[] { Scopes.OpenId, Scopes.Profile, Scopes.Email };

        var result = _scopeManager.Validate(_tenant, scopes, null, null, out var definitions, out var error);

        Assert.True(result);
        Assert.Null(error);
        Assert.NotNull(definitions);
        Assert.Equal(3, definitions.Length);
        Assert.Contains(definitions, d => d.Scope == Scopes.OpenId);
        Assert.Contains(definitions, d => d.Scope == Scopes.Profile);
        Assert.Contains(definitions, d => d.Scope == Scopes.Email);
    }

    [Fact]
    public void Validate_WithCustomScopes_ShouldSucceed()
    {
        var scopes = new[] { "custom:read", "custom:write" };

        var result = _scopeManager.Validate(_tenant, scopes, null, null, out var definitions, out var error);

        Assert.True(result);
        Assert.Null(error);
        Assert.NotNull(definitions);
        Assert.Equal(2, definitions.Length);
        Assert.Contains(definitions, d => d.Scope == "custom:read");
        Assert.Contains(definitions, d => d.Scope == "custom:write");
    }

    [Fact]
    public void Validate_WithUnregisteredScope_ShouldFail()
    {
        var scopes = new[] { Scopes.OpenId, "unknown-scope" };

        var result = _scopeManager.Validate(_tenant, scopes, null, null, out var definitions, out var error);

        Assert.False(result);
        Assert.Null(definitions);
        Assert.NotNull(error);
        Assert.Equal("The scope is not available", error);
    }

    [Fact]
    public void Validate_WithResourceScopes_ShouldSucceed()
    {
        var scopes = new[] { "resource:read", "resource:write" };
        var resources = new[]
        {
            new ResourceDefinition(new Uri("https://api.example.com"),
                new ScopeDefinition("resource:read", "read_claim"),
                new ScopeDefinition("resource:write", "write_claim"))
        };

        var result = _scopeManager.Validate(_tenant, scopes, resources, null, out var definitions, out var error);

        Assert.True(result);
        Assert.Null(error);
        Assert.NotNull(definitions);
        // Resource scopes don't add to definitions, they're just validated
        Assert.Empty(definitions);
    }

    [Fact]
    public void Validate_WithMixedScopes_ShouldSucceed()
    {
        var scopes = new[] { Scopes.OpenId, "custom:read", "resource:api" };
        var resources = new[]
        {
            new ResourceDefinition(new Uri("https://api.example.com"),
                new ScopeDefinition("resource:api", "api_claim"))
        };

        var result = _scopeManager.Validate(_tenant, scopes, resources, null, out var definitions, out var error);

        Assert.True(result);
        Assert.Null(error);
        Assert.NotNull(definitions);
        Assert.Equal(2, definitions.Length); // openid + custom:read (not resource:api)
        Assert.Contains(definitions, d => d.Scope == Scopes.OpenId);
        Assert.Contains(definitions, d => d.Scope == "custom:read");
    }

    [Fact]
    public void Validate_WithEmptyScopes_ShouldSucceed()
    {
        var scopes = Enumerable.Empty<string>();

        var result = _scopeManager.Validate(_tenant, scopes, null, null, out var definitions, out var error);

        Assert.True(result);
        Assert.Null(error);
        Assert.NotNull(definitions);
        Assert.Empty(definitions);
    }

    [Fact]
    public void Validate_WithNullResources_ShouldValidateAgainstScopeManagerOnly()
    {
        var scopes = new[] { Scopes.OpenId, "custom:read" };

        var result = _scopeManager.Validate(_tenant, scopes, null, null, out var definitions, out var error);

        Assert.True(result);
        Assert.Null(error);
        Assert.NotNull(definitions);
        Assert.Equal(2, definitions.Length);
    }

    [Fact]
    public void Validate_WithEmptyResources_ShouldValidateAgainstScopeManagerOnly()
    {
        var scopes = new[] { Scopes.OpenId };
        var resources = Array.Empty<ResourceDefinition>();

        var result = _scopeManager.Validate(_tenant, scopes, resources, null, out var definitions, out var error);

        Assert.True(result);
        Assert.Null(error);
        Assert.NotNull(definitions);
        Assert.Single(definitions);
    }

    [Fact]
    public void Validate_WithScopeNotInEitherSource_ShouldFail()
    {
        var scopes = new[] { "completely-unknown" };
        var resources = new[]
        {
            new ResourceDefinition(new Uri("https://api.example.com"),
                new ScopeDefinition("resource:api", "api_claim"))
        };

        var result = _scopeManager.Validate(_tenant, scopes, resources, null, out var definitions, out var error);

        Assert.False(result);
        Assert.Null(definitions);
        Assert.NotNull(error);
        Assert.Equal("The scope is not available", error);
    }

    [Fact]
    public void Validate_ShouldPreserveScopeDefinitionProperties()
    {
        var scopes = new[] { "custom:read" };

        var result = _scopeManager.Validate(_tenant, scopes, null, null, out var definitions, out _);

        Assert.True(result);
        Assert.NotNull(definitions);
        var definition = Assert.Single(definitions);
        Assert.Equal("custom:read", definition.Scope);
        Assert.Single(definition.ClaimTypes);
        Assert.Equal("read_claim", definition.ClaimTypes[0]);
    }

    [Fact]
    public void Validate_IsCaseSensitive()
    {
        var scopes = new[] { "OPENID" };

        var result = _scopeManager.Validate(_tenant, scopes, null, null, out var definitions, out var error);

        Assert.False(result);
        Assert.Null(definitions);
        Assert.NotNull(error);
    }

    [Fact]
    public void Validate_WithDuplicateScopes_ShouldIncludeBoth()
    {
        var scopes = new[] { Scopes.OpenId, Scopes.OpenId };

        var result = _scopeManager.Validate(_tenant, scopes, null, null, out var definitions, out _);

        Assert.True(result);
        Assert.NotNull(definitions);
        Assert.Equal(2, definitions.Length);
        Assert.All(definitions, d => Assert.Equal(Scopes.OpenId, d.Scope));
    }

    [Fact]
    public void Validate_WithMultipleResources_ShouldValidateAgainstAll()
    {
        var scopes = new[] { "api1:read", "api2:write" };
        var resources = new[]
        {
            new ResourceDefinition(new Uri("https://api1.example.com"),
                new ScopeDefinition("api1:read", "read_claim")),
            new ResourceDefinition(new Uri("https://api2.example.com"),
                new ScopeDefinition("api2:write", "write_claim"))
        };

        var result = _scopeManager.Validate(_tenant, scopes, resources, null, out var definitions, out var error);

        Assert.True(result);
        Assert.Null(error);
        Assert.NotNull(definitions);
        Assert.Empty(definitions); // Resource scopes don't add to definitions
    }

    [Fact]
    public void Validate_WithResourceHavingMultipleScopes_ShouldValidate()
    {
        var scopes = new[] { "api:read", "api:write", "api:delete" };
        var resources = new[]
        {
            new ResourceDefinition(new Uri("https://api.example.com"),
                new ScopeDefinition("api:read", "read_claim"),
                new ScopeDefinition("api:write", "write_claim"),
                new ScopeDefinition("api:delete", "delete_claim"))
        };

        var result = _scopeManager.Validate(_tenant, scopes, resources, null, out var definitions, out var error);

        Assert.True(result);
        Assert.Null(error);
        Assert.NotNull(definitions);
        Assert.Empty(definitions);
    }

    [Fact]
    public void Validate_WithFirstScopeInvalid_ShouldFailImmediately()
    {
        var scopes = new[] { "invalid", Scopes.OpenId };

        var result = _scopeManager.Validate(_tenant, scopes, null, null, out var definitions, out var error);

        Assert.False(result);
        Assert.Null(definitions);
        Assert.NotNull(error);
        Assert.Equal("The scope is not available", error);
    }

    [Fact]
    public void Validate_WithOfflineAccessScope_ShouldSucceed()
    {
        var scopes = new[] { Scopes.OpenId, Scopes.OfflineAccess };

        var result = _scopeManager.Validate(_tenant, scopes, null, null, out var definitions, out var error);

        Assert.True(result);
        Assert.Null(error);
        Assert.NotNull(definitions);
        Assert.Equal(2, definitions.Length);
        Assert.Contains(definitions, d => d.Scope == Scopes.OfflineAccess);
    }

    [Fact]
    public void Validate_WithAllStandardScopes_ShouldSucceed()
    {
        var scopes = new[]
        {
            Scopes.OpenId, Scopes.Profile, Scopes.Email,
            Scopes.Address, Scopes.Phone, Scopes.OfflineAccess
        };

        var result = _scopeManager.Validate(_tenant, scopes, null, null, out var definitions, out var error);

        Assert.True(result);
        Assert.Null(error);
        Assert.NotNull(definitions);
        Assert.Equal(6, definitions.Length);
    }

    [Fact]
    public void Validate_ShouldPreserveOrderOfScopes()
    {
        var scopes = new[] { Scopes.Email, Scopes.Profile, Scopes.OpenId };

        var result = _scopeManager.Validate(_tenant, scopes, null, null, out var definitions, out _);

        Assert.True(result);
        Assert.NotNull(definitions);
        Assert.Equal(3, definitions.Length);
        Assert.Equal(Scopes.Email, definitions[0].Scope);
        Assert.Equal(Scopes.Profile, definitions[1].Scope);
        Assert.Equal(Scopes.OpenId, definitions[2].Scope);
    }

    // RFC 6749 section 3.3: the server restricts scope by policy, even for a scope registered server-wide
    [Fact]
    public void Validate_RequestedScopeNotInClientAllowedScopes_ShouldReject()
    {
        var scopes = new[] { Scopes.OpenId, Scopes.Profile };
        var allowedClientScopes = new[] { Scopes.OpenId };

        var result = _scopeManager.Validate(_tenant, scopes, null, allowedClientScopes, out var definitions, out _);

        Assert.False(result);
        Assert.Null(definitions);
    }

    [Fact]
    public void Validate_RequestedScopesWithinClientAllowedScopes_ShouldSucceed()
    {
        var scopes = new[] { Scopes.OpenId };
        var allowedClientScopes = new[] { Scopes.OpenId, Scopes.Profile };

        var result = _scopeManager.Validate(_tenant, scopes, null, allowedClientScopes, out var definitions, out _);

        Assert.True(result);
        Assert.NotNull(definitions);
    }

    [Fact]
    public void Validate_EmptyClientAllowedScopes_ShouldNotRestrict()
    {
        var scopes = new[] { Scopes.OpenId, Scopes.Profile };

        var result = _scopeManager.Validate(_tenant, scopes, null, [], out var definitions, out _);

        Assert.True(result);
        Assert.NotNull(definitions);
    }
}
