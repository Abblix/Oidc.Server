// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.BackChannelAuthentication.Validation;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.ScopeManagement;
using Abblix.Oidc.Server.Model;
using Moq;
using Xunit;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Abblix.Oidc.Server.Features.MultiTenancy;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.BackChannelAuthentication.Validation;

public class ScopeValidatorTests
{
    private readonly Mock<IScopeManager> _scopeManager;
    private readonly ScopeValidator _validator;

    public ScopeValidatorTests()
    {
        _scopeManager = new Mock<IScopeManager>(MockBehavior.Strict);
        _validator = new ScopeValidator(_scopeManager.Object);
    }

    private BackChannelAuthenticationValidationContext CreateContext(
        string[]? scopes = null,
        OfflineAccess offlineAccess = OfflineAccess.Disabled,
        ResourceDefinition[]? resources = null,
        string[]? allowedGrantTypes = null)
    {
        var request = new BackChannelAuthenticationRequest
        {
            Scope = scopes ?? [TestConstants.DefaultScope]
        };

        var clientRequest = new ClientRequest { ClientId = "test-client" };

        return new BackChannelAuthenticationValidationContext(request, clientRequest)
        {
            ClientInfo = new ClientInfo("test-client")
            {
                OfflineAccess = offlineAccess,
                AllowedGrantTypes = allowedGrantTypes ?? [GrantTypes.Ciba, GrantTypes.RefreshToken],
            },
            Resources = resources!
        };
    }

    private delegate bool TryGetCallback(TenantDefinition tenant, string scope, out ScopeDefinition? definition);

    [Fact]
    public async Task ValidateAsync_WithValidOpenIdScope_ShouldReturnNull()
    {
        var openidDefinition = new ScopeDefinition(TestConstants.DefaultScope, Array.Empty<string>());

        _scopeManager
            .Setup(sm => sm.TryGet(TestTenant.Matched, TestConstants.DefaultScope, out It.Ref<ScopeDefinition?>.IsAny))
            .Returns(new TryGetCallback((TenantDefinition _, string s, out ScopeDefinition? def) =>
            {
                def = openidDefinition;
                return true;
            }));

        var context = CreateContext(scopes: [TestConstants.DefaultScope]);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.NotNull(context.Scope);
        Assert.Single(context.Scope);
    }

    [Fact]
    public async Task ValidateAsync_WithOfflineAccessNotAllowed_ShouldReturnInvalidScope()
    {
        var context = CreateContext(
            scopes: [TestConstants.DefaultScope, Scopes.OfflineAccess],
            offlineAccess: OfflineAccess.Disabled);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidScope, result.Error);
        Assert.Equal("This client is not allowed to request for offline access", result.ErrorDescription);
    }

    [Fact]
    public async Task ValidateAsync_WithOfflineAccessAllowed_ShouldReturnNull()
    {
        var openidDefinition = new ScopeDefinition(TestConstants.DefaultScope, Array.Empty<string>());
        var offlineAccessDefinition = new ScopeDefinition(Scopes.OfflineAccess, Array.Empty<string>());

        _scopeManager
            .Setup(sm => sm.TryGet(TestTenant.Matched, TestConstants.DefaultScope, out It.Ref<ScopeDefinition?>.IsAny))
            .Returns(new TryGetCallback((TenantDefinition _, string s, out ScopeDefinition? def) =>
            {
                def = openidDefinition;
                return true;
            }));

        _scopeManager
            .Setup(sm => sm.TryGet(TestTenant.Matched, Scopes.OfflineAccess, out It.Ref<ScopeDefinition?>.IsAny))
            .Returns(new TryGetCallback((TenantDefinition _, string s, out ScopeDefinition? def) =>
            {
                def = offlineAccessDefinition;
                return true;
            }));

        var context = CreateContext(
            scopes: [TestConstants.DefaultScope, Scopes.OfflineAccess],
            offlineAccess: OfflineAccess.ConsentRequired);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.NotNull(context.Scope);
        Assert.Equal(2, context.Scope.Length);
    }

    // offline_access is ignored for a client that may not receive the refresh token it asks for, by refresh or
    // token exchange grant, so the end user is not asked for it and the grant does not carry it.
    [Theory]
    [InlineData(new[] { GrantTypes.Ciba }, OfflineAccess.ConsentRequired, false)]
    [InlineData(new[] { GrantTypes.Ciba }, OfflineAccess.Disabled, false)]
    [InlineData(new[] { GrantTypes.Ciba, GrantTypes.RefreshToken }, OfflineAccess.ConsentRequired, true)]
    [InlineData(new[] { GrantTypes.Ciba, GrantTypes.TokenExchange }, OfflineAccess.ConsentRequired, true)]
    public async Task OfflineAccess_IsReceivedOnlyByAClientThatMayReceiveARefreshToken(
        string[] allowedGrantTypes, OfflineAccess offlineAccess, bool received)
    {
        _scopeManager
            .Setup(sm => sm.TryGet(TestTenant.Matched, It.IsAny<string>(), out It.Ref<ScopeDefinition?>.IsAny))
            .Returns(new TryGetCallback((TenantDefinition _, string s, out ScopeDefinition? def) =>
            {
                def = new ScopeDefinition(s, Array.Empty<string>());
                return true;
            }));
        var context = CreateContext(
            scopes: [TestConstants.DefaultScope, Scopes.OfflineAccess],
            offlineAccess: offlineAccess,
            allowedGrantTypes: allowedGrantTypes);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Equal(received, Array.Exists(context.Scope, scope => scope.Scope == Scopes.OfflineAccess));
        Assert.Contains(context.Scope, scope => scope.Scope == TestConstants.DefaultScope);
    }

    [Fact]
    public async Task ValidateAsync_WithUnknownScope_ShouldReturnInvalidScope()
    {
        _scopeManager
            .Setup(sm => sm.TryGet(TestTenant.Matched, "unknown_scope", out It.Ref<ScopeDefinition?>.IsAny))
            .Returns(new TryGetCallback((TenantDefinition _, string s, out ScopeDefinition? def) =>
            {
                def = null;
                return false;
            }));

        var context = CreateContext(scopes: ["unknown_scope"]);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidScope, result.Error);
        Assert.Equal("The scope is not available", result.ErrorDescription);
    }

    [Fact]
    public async Task ValidateAsync_WithMultipleValidScopes_ShouldReturnNull()
    {
        var openidDef = new ScopeDefinition(TestConstants.DefaultScope, Array.Empty<string>());
        var profileDef = new ScopeDefinition(Scopes.Profile, Array.Empty<string>());
        var emailDef = new ScopeDefinition(Scopes.Email, Array.Empty<string>());

        _scopeManager
            .Setup(sm => sm.TryGet(TestTenant.Matched, TestConstants.DefaultScope, out It.Ref<ScopeDefinition?>.IsAny))
            .Returns(new TryGetCallback((TenantDefinition _, string s, out ScopeDefinition? def) =>
            {
                def = openidDef;
                return true;
            }));

        _scopeManager
            .Setup(sm => sm.TryGet(TestTenant.Matched, Scopes.Profile, out It.Ref<ScopeDefinition?>.IsAny))
            .Returns(new TryGetCallback((TenantDefinition _, string s, out ScopeDefinition? def) =>
            {
                def = profileDef;
                return true;
            }));

        _scopeManager
            .Setup(sm => sm.TryGet(TestTenant.Matched, Scopes.Email, out It.Ref<ScopeDefinition?>.IsAny))
            .Returns(new TryGetCallback((TenantDefinition _, string s, out ScopeDefinition? def) =>
            {
                def = emailDef;
                return true;
            }));

        var context = CreateContext(scopes: [TestConstants.DefaultScope, Scopes.Profile, Scopes.Email]);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.NotNull(context.Scope);
        Assert.Equal(3, context.Scope.Length);
    }

    [Fact]
    public async Task ValidateAsync_WithScopeFromResource_ShouldReturnNull()
    {
        var openidDef = new ScopeDefinition(TestConstants.DefaultScope, Array.Empty<string>());
        var resourceScopeDef = new ScopeDefinition("api:read", Array.Empty<string>());

        var resourceDefinition = new ResourceDefinition(
            new Uri("https://api.example.com"),
            resourceScopeDef);

        _scopeManager
            .Setup(sm => sm.TryGet(TestTenant.Matched, TestConstants.DefaultScope, out It.Ref<ScopeDefinition?>.IsAny))
            .Returns(new TryGetCallback((TenantDefinition _, string s, out ScopeDefinition? def) =>
            {
                def = openidDef;
                return true;
            }));

        _scopeManager
            .Setup(sm => sm.TryGet(TestTenant.Matched, "api:read", out It.Ref<ScopeDefinition?>.IsAny))
            .Returns(new TryGetCallback((TenantDefinition _, string s, out ScopeDefinition? def) =>
            {
                def = null;
                return false;
            }));

        var context = CreateContext(
            scopes: [TestConstants.DefaultScope, "api:read"],
            resources: [resourceDefinition]);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.NotNull(context.Scope);
        Assert.Single(context.Scope);
    }

    [Fact]
    public async Task ValidateAsync_OnSuccess_ShouldSetScopeOnContext()
    {
        var openidDefinition = new ScopeDefinition(TestConstants.DefaultScope, Array.Empty<string>());

        _scopeManager
            .Setup(sm => sm.TryGet(TestTenant.Matched, TestConstants.DefaultScope, out It.Ref<ScopeDefinition?>.IsAny))
            .Returns(new TryGetCallback((TenantDefinition _, string s, out ScopeDefinition? def) =>
            {
                def = openidDefinition;
                return true;
            }));

        var context = CreateContext(scopes: [TestConstants.DefaultScope]);

        await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(context.Scope);
        Assert.Single(context.Scope);
        Assert.Equal(TestConstants.DefaultScope, context.Scope[0].Scope);
    }

    [Fact]
    public async Task ValidateAsync_WithMixedScopes_ShouldFailAtFirstUnknown()
    {
        var openidDef = new ScopeDefinition(TestConstants.DefaultScope, Array.Empty<string>());

        _scopeManager
            .Setup(sm => sm.TryGet(TestTenant.Matched, TestConstants.DefaultScope, out It.Ref<ScopeDefinition?>.IsAny))
            .Returns(new TryGetCallback((TenantDefinition _, string s, out ScopeDefinition? def) =>
            {
                def = openidDef;
                return true;
            }));

        _scopeManager
            .Setup(sm => sm.TryGet(TestTenant.Matched, "unknown", out It.Ref<ScopeDefinition?>.IsAny))
            .Returns(new TryGetCallback((TenantDefinition _, string s, out ScopeDefinition? def) =>
            {
                def = null;
                return false;
            }));

        var context = CreateContext(scopes: [TestConstants.DefaultScope, "unknown", Scopes.Profile]);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidScope, result.Error);
    }

    [Fact]
    public async Task ValidateAsync_OfflineAccessCheck_ShouldHappenFirst()
    {
        // No scope manager setup: offline_access must be refused before it is consulted.
        var context = CreateContext(
            scopes: [TestConstants.DefaultScope, Scopes.OfflineAccess],
            offlineAccess: OfflineAccess.Disabled);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidScope, result.Error);
        Assert.Contains("offline access", result.ErrorDescription);
        _scopeManager.VerifyNoOtherCalls();
    }

    // RFC 6749 section 3.3: a client required to name its scope is refused invalid_scope when it names none.
    [Theory]
    [InlineData(false, null)]
    [InlineData(true, ErrorCodes.InvalidScope)]
    public async Task ARequestNamingNoScope_IsServedWithTheDefaultOrRefused(bool requireScope, string? error)
    {
        var definition = new ScopeDefinition(TestConstants.DefaultScope, Array.Empty<string>());
        _scopeManager
            .Setup(sm => sm.TryGet(TestTenant.Matched, TestConstants.DefaultScope, out It.Ref<ScopeDefinition?>.IsAny))
            .Returns(new TryGetCallback((TenantDefinition _, string s, out ScopeDefinition? def) =>
            {
                def = definition;
                return true;
            }));
        var context = CreateContext(scopes: []);
        context.ClientInfo = new ClientInfo("test-client")
        {
            DefaultScope = [TestConstants.DefaultScope],
            RequireScope = requireScope,
        };

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Equal(error, result?.Error);
        Assert.Equal(
            requireScope ? null : TestConstants.DefaultScope, context.Scope is [var served] ? served.Scope : null);
    }

    [Fact]
    public async Task ADefaultCarryingOfflineAccess_IsServedWithoutItForAClientThatMayNotReceiveIt()
    {
        _scopeManager
            .Setup(sm => sm.TryGet(TestTenant.Matched, It.IsAny<string>(), out It.Ref<ScopeDefinition?>.IsAny))
            .Returns(new TryGetCallback((TenantDefinition _, string s, out ScopeDefinition? def) =>
            {
                def = new ScopeDefinition(s, Array.Empty<string>());
                return true;
            }));
        var context = CreateContext(
            scopes: [],
            offlineAccess: OfflineAccess.ConsentRequired,
            allowedGrantTypes: [GrantTypes.Ciba]);
        context.ClientInfo.DefaultScope = [TestConstants.DefaultScope, Scopes.OfflineAccess];

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Equal(TestConstants.DefaultScope, Assert.Single(context.Scope).Scope);
    }

    // Naming only an offline_access the client may not receive names no scope, so the request gets the client's
    // default, or invalid_scope from a client required to name one.
    [Theory]
    [InlineData(false, null)]
    [InlineData(true, ErrorCodes.InvalidScope)]
    public async Task OfflineAccessAlone_FromAClientThatMayNotReceiveIt_NamesNoScope(bool requireScope, string? error)
    {
        _scopeManager
            .Setup(sm => sm.TryGet(TestTenant.Matched, It.IsAny<string>(), out It.Ref<ScopeDefinition?>.IsAny))
            .Returns(new TryGetCallback((TenantDefinition _, string s, out ScopeDefinition? def) =>
            {
                def = new ScopeDefinition(s, Array.Empty<string>());
                return true;
            }));
        var context = CreateContext(
            scopes: [Scopes.OfflineAccess],
            offlineAccess: OfflineAccess.ConsentRequired,
            allowedGrantTypes: [GrantTypes.Ciba]);
        context.ClientInfo.DefaultScope = [TestConstants.DefaultScope];
        context.ClientInfo.RequireScope = requireScope;

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Equal(error, result?.Error);
        Assert.Equal(
            requireScope ? null : TestConstants.DefaultScope, context.Scope is [var served] ? served.Scope : null);
    }
}
