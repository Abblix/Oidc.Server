// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Linq;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ScopeManagement;
using Microsoft.Extensions.Options;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.ScopeManagement;

public class ScopeManagerTests
{
    [Fact]
    public void Constructor_WithNoCustomScopes_ShouldRegisterStandardScopes()
    {
        var options = Options.Create(new TestIssuer());

        var manager = SingleIssuer.ScopeManager();
        var tenant = options.Value.ToTenant();

        Assert.True(manager.TryGet(tenant, Scopes.OpenId, out var openId));
        Assert.Equal(Scopes.OpenId, openId.Scope);

        Assert.True(manager.TryGet(tenant, Scopes.Profile, out var profile));
        Assert.Equal(Scopes.Profile, profile.Scope);

        Assert.True(manager.TryGet(tenant, Scopes.Email, out var email));
        Assert.Equal(Scopes.Email, email.Scope);

        Assert.True(manager.TryGet(tenant, Scopes.Address, out var address));
        Assert.Equal(Scopes.Address, address.Scope);

        Assert.True(manager.TryGet(tenant, Scopes.Phone, out var phone));
        Assert.Equal(Scopes.Phone, phone.Scope);

        Assert.True(manager.TryGet(tenant, Scopes.OfflineAccess, out var offlineAccess));
        Assert.Equal(Scopes.OfflineAccess, offlineAccess.Scope);
    }

    [Fact]
    public void Constructor_WithCustomScopes_ShouldRegisterCustomScopes()
    {
        var customScope = new ScopeDefinition("custom:read", "claim1", "claim2");

        var options = Options.Create(new TestIssuer
        {
            Scopes = [customScope]
        });

        var manager = SingleIssuer.ScopeManager();
        var tenant = options.Value.ToTenant();

        Assert.True(manager.TryGet(tenant, "custom:read", out var retrieved));
        Assert.Equal("custom:read", retrieved.Scope);
        Assert.Equal(2, retrieved.ClaimTypes.Length);
        Assert.Contains("claim1", retrieved.ClaimTypes);
        Assert.Contains("claim2", retrieved.ClaimTypes);
    }

    [Fact]
    public void Constructor_WithMultipleCustomScopes_ShouldRegisterAll()
    {
        var scopes = new[]
        {
            new ScopeDefinition("api:read"),
            new ScopeDefinition("api:write"),
            new ScopeDefinition("admin")
        };

        var options = Options.Create(new TestIssuer { Scopes = scopes });

        var manager = SingleIssuer.ScopeManager();
        var tenant = options.Value.ToTenant();

        Assert.True(manager.TryGet(tenant, "api:read", out _));
        Assert.True(manager.TryGet(tenant, "api:write", out _));
        Assert.True(manager.TryGet(tenant, "admin", out _));
    }

    [Fact]
    public void TryGet_WithUnregisteredScope_ShouldReturnFalse()
    {
        var options = Options.Create(new TestIssuer());
        var manager = SingleIssuer.ScopeManager();
        var tenant = options.Value.ToTenant();

        var result = manager.TryGet(tenant, "unknown-scope", out var definition);

        Assert.False(result);
        Assert.Null(definition);
    }

    [Fact]
    public void TryGet_IsCaseSensitive()
    {
        var options = Options.Create(new TestIssuer());
        var manager = SingleIssuer.ScopeManager();
        var tenant = options.Value.ToTenant();

        Assert.True(manager.TryGet(tenant, Scopes.OpenId, out _));
        Assert.False(manager.TryGet(tenant, "OpenId", out _));
        Assert.False(manager.TryGet(tenant, "OPENID", out _));
    }

    // A redefinition can neither narrow what OIDC Core assigns to the scope nor be silently discarded
    [Fact]
    public void Constructor_CustomScopeSameAsStandard_ShouldExtendStandardClaims()
    {
        var customProfile = new ScopeDefinition(Scopes.Profile, "custom_claim");

        var options = Options.Create(new TestIssuer
        {
            Scopes = [customProfile]
        });

        var manager = SingleIssuer.ScopeManager();
        var tenant = options.Value.ToTenant();

        Assert.True(manager.TryGet(tenant, Scopes.Profile, out var retrieved));
        foreach (var standardClaim in StandardScopes.Profile.ClaimTypes)
            Assert.Contains(standardClaim, retrieved.ClaimTypes);
        Assert.Contains("custom_claim", retrieved.ClaimTypes);
    }

    [Fact]
    public void Constructor_CustomScopeRestatingStandardClaim_ShouldNotDuplicateIt()
    {
        var restated = StandardScopes.Email.ClaimTypes[0];
        var options = Options.Create(new TestIssuer
        {
            Scopes = [new ScopeDefinition(Scopes.Email, restated)]
        });

        var manager = SingleIssuer.ScopeManager();
        var tenant = options.Value.ToTenant();

        Assert.True(manager.TryGet(tenant, Scopes.Email, out var retrieved));
        Assert.Single(retrieved.ClaimTypes, claim => claim == restated);
    }

    [Fact]
    public void GetEnumerator_ShouldEnumerateAllScopes()
    {
        var customScope = new ScopeDefinition("custom");
        var options = Options.Create(new TestIssuer { Scopes = [customScope] });
        var manager = SingleIssuer.ScopeManager();
        var tenant = options.Value.ToTenant();

        var scopes = manager.ScopesOf(tenant).ToArray();

        // 6 standard scopes + 1 custom
        Assert.Equal(7, scopes.Length);
        Assert.Contains(scopes, s => s.Scope == Scopes.OpenId);
        Assert.Contains(scopes, s => s.Scope == Scopes.Profile);
        Assert.Contains(scopes, s => s.Scope == Scopes.Email);
        Assert.Contains(scopes, s => s.Scope == Scopes.Address);
        Assert.Contains(scopes, s => s.Scope == Scopes.Phone);
        Assert.Contains(scopes, s => s.Scope == Scopes.OfflineAccess);
        Assert.Contains(scopes, s => s.Scope == "custom");
    }

    [Fact]
    public void Constructor_WithEmptyCustomScopesArray_ShouldRegisterStandardScopesOnly()
    {
        var options = Options.Create(new TestIssuer { Scopes = [] });

        var manager = SingleIssuer.ScopeManager();
        var tenant = options.Value.ToTenant();
        var scopes = manager.ScopesOf(tenant).ToArray();

        Assert.Equal(6, scopes.Length);
        Assert.All(scopes, s => Assert.Contains(s.Scope, new[]
        {
            Scopes.OpenId, Scopes.Profile, Scopes.Email,
            Scopes.Address, Scopes.Phone, Scopes.OfflineAccess
        }));
    }

    [Fact]
    public void Constructor_WithNullCustomScopes_ShouldRegisterStandardScopesOnly()
    {
        var options = Options.Create(new TestIssuer { Scopes = null });

        var manager = SingleIssuer.ScopeManager();
        var tenant = options.Value.ToTenant();
        var scopes = manager.ScopesOf(tenant).ToArray();

        Assert.Equal(6, scopes.Length);
    }

    [Fact]
    public void TryGet_ShouldPreserveScopeDefinitionProperties()
    {
        var customScope = new ScopeDefinition("api:full", "claim1", "claim2", "claim3");

        var options = Options.Create(new TestIssuer { Scopes = [customScope] });
        var manager = SingleIssuer.ScopeManager();
        var tenant = options.Value.ToTenant();

        var result = manager.TryGet(tenant, "api:full", out var definition);

        Assert.True(result);
        Assert.Equal("api:full", definition!.Scope);
        Assert.Equal(3, definition.ClaimTypes.Length);
        Assert.Contains("claim1", definition.ClaimTypes);
        Assert.Contains("claim2", definition.ClaimTypes);
        Assert.Contains("claim3", definition.ClaimTypes);
    }

    [Fact]
    public void TryGet_StandardScopes_ShouldHaveClaimTypes()
    {
        var options = Options.Create(new TestIssuer());
        var manager = SingleIssuer.ScopeManager();
        var tenant = options.Value.ToTenant();

        Assert.True(manager.TryGet(tenant, Scopes.OpenId, out var openId));
        Assert.NotNull(openId.ClaimTypes);
        Assert.NotEmpty(openId.ClaimTypes);
        Assert.Contains("sub", openId.ClaimTypes);

        Assert.True(manager.TryGet(tenant, Scopes.Profile, out var profile));
        Assert.NotNull(profile.ClaimTypes);
        Assert.NotEmpty(profile.ClaimTypes);
        Assert.Contains("name", profile.ClaimTypes);
    }

    [Fact]
    public void Constructor_WithDuplicateCustomScopes_ShouldMergeClaims()
    {
        var scopes = new[]
        {
            new ScopeDefinition("duplicate", "claim1"),
            new ScopeDefinition("duplicate", "claim2")
        };

        var options = Options.Create(new TestIssuer { Scopes = scopes });

        var manager = SingleIssuer.ScopeManager();
        var tenant = options.Value.ToTenant();

        Assert.True(manager.TryGet(tenant, "duplicate", out var definition));
        Assert.Equal(["claim1", "claim2"], definition.ClaimTypes);
    }

    [Fact]
    public void GetEnumerator_WithDuplicates_ShouldNotReturnDuplicates()
    {
        var scopes = new[]
        {
            new ScopeDefinition("api"),
            new ScopeDefinition("api")
        };

        var options = Options.Create(new TestIssuer { Scopes = scopes });
        var manager = SingleIssuer.ScopeManager();
        var tenant = options.Value.ToTenant();

        var allScopes = manager.ScopesOf(tenant).ToArray();
        var apiScopes = allScopes.Where(s => s.Scope == "api").ToArray();

        Assert.Single(apiScopes);
    }
}
