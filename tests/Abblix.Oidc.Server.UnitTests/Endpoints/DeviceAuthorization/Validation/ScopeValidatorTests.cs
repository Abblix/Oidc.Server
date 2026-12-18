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
using Abblix.Oidc.Server.Endpoints.DeviceAuthorization.Validation;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.ScopeManagement;
using Abblix.Oidc.Server.Model;
using Moq;
using Xunit;
using Abblix.Oidc.Server.Features.MultiTenancy;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.DeviceAuthorization.Validation;

// offline_access is refused only for a client whose offline access is disabled. The user approves on the
// device, so a prompt=consent client receives it here too.
public class ScopeValidatorTests
{
    private delegate bool TryGetCallback(TenantDefinition tenant, string scope, out ScopeDefinition? definition);

    [Theory]
    [InlineData(OfflineAccess.Disabled, ErrorCodes.InvalidScope)]
    [InlineData(OfflineAccess.ConsentRequired, null)]
    [InlineData(OfflineAccess.Allowed, null)]
    public async Task ValidateAsync_OfflineAccess_IsRefusedOnlyWhenDisabled(OfflineAccess offlineAccess, string? error)
    {
        var scopeManager = new Mock<IScopeManager>();
        scopeManager
            .Setup(m => m.TryGet(TestTenant.Matched, It.IsAny<string>(), out It.Ref<ScopeDefinition?>.IsAny))
            .Returns(new TryGetCallback((TenantDefinition _, string scope, out ScopeDefinition? definition) =>
            {
                definition = new ScopeDefinition(scope);
                return true;
            }));
        var validator = new ScopeValidator(scopeManager.Object);
        var context = new DeviceAuthorizationValidationContext(
            new DeviceAuthorizationRequest { Scope = [Scopes.OpenId, Scopes.OfflineAccess] },
            new ClientRequest { ClientId = "device-client" })
        {
            ClientInfo = new ClientInfo("device-client")
            {
                OfflineAccess = offlineAccess,
                AllowedGrantTypes = [GrantTypes.DeviceAuthorization, GrantTypes.RefreshToken],
            },
        };

        var result = await validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Equal(error, result?.Error);
    }

    // offline_access is ignored for a client that may not receive the refresh token it asks for, by refresh or
    // token exchange grant, so the end user is not asked for it and the grant does not carry it.
    [Theory]
    [InlineData(new[] { GrantTypes.DeviceAuthorization }, OfflineAccess.ConsentRequired, false)]
    [InlineData(new[] { GrantTypes.DeviceAuthorization }, OfflineAccess.Disabled, false)]
    [InlineData(new[] { GrantTypes.DeviceAuthorization, GrantTypes.RefreshToken }, OfflineAccess.ConsentRequired, true)]
    [InlineData(new[] { GrantTypes.DeviceAuthorization, GrantTypes.TokenExchange }, OfflineAccess.ConsentRequired, true)]
    public async Task OfflineAccess_IsReceivedOnlyByAClientThatMayReceiveARefreshToken(
        string[] allowedGrantTypes, OfflineAccess offlineAccess, bool received)
    {
        var scopeManager = new Mock<IScopeManager>();
        scopeManager
            .Setup(m => m.TryGet(TestTenant.Matched, It.IsAny<string>(), out It.Ref<ScopeDefinition?>.IsAny))
            .Returns(new TryGetCallback((TenantDefinition _, string scope, out ScopeDefinition? definition) =>
            {
                definition = new ScopeDefinition(scope);
                return true;
            }));
        var context = new DeviceAuthorizationValidationContext(
            new DeviceAuthorizationRequest { Scope = [Scopes.OpenId, Scopes.OfflineAccess] },
            new ClientRequest { ClientId = "device-client" })
        {
            ClientInfo = new ClientInfo("device-client")
            {
                OfflineAccess = offlineAccess,
                AllowedGrantTypes = allowedGrantTypes,
            },
        };

        var result = await new ScopeValidator(scopeManager.Object).ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Equal(received, Array.Exists(context.Scope, scope => scope.Scope == Scopes.OfflineAccess));
        Assert.Contains(context.Scope, scope => scope.Scope == Scopes.OpenId);
    }

    [Fact]
    public async Task ADefaultCarryingOfflineAccess_IsServedWithoutItForAClientThatMayNotReceiveIt()
    {
        var scopeManager = new Mock<IScopeManager>();
        scopeManager
            .Setup(m => m.TryGet(TestTenant.Matched, It.IsAny<string>(), out It.Ref<ScopeDefinition?>.IsAny))
            .Returns(new TryGetCallback((TenantDefinition _, string scope, out ScopeDefinition? definition) =>
            {
                definition = new ScopeDefinition(scope);
                return true;
            }));
        var context = new DeviceAuthorizationValidationContext(
            new DeviceAuthorizationRequest(), new ClientRequest { ClientId = "device-client" })
        {
            ClientInfo = new ClientInfo("device-client")
            {
                OfflineAccess = OfflineAccess.ConsentRequired,
                AllowedGrantTypes = [GrantTypes.DeviceAuthorization],
                DefaultScope = [Scopes.OpenId, Scopes.OfflineAccess],
            },
        };

        var result = await new ScopeValidator(scopeManager.Object).ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Equal(Scopes.OpenId, Assert.Single(context.Scope).Scope);
    }

    // Naming only an offline_access the client may not receive names no scope, so the request gets the client's
    // default, or invalid_scope from a client required to name one.
    [Theory]
    [InlineData(false, null)]
    [InlineData(true, ErrorCodes.InvalidScope)]
    public async Task OfflineAccessAlone_FromAClientThatMayNotReceiveIt_NamesNoScope(bool requireScope, string? error)
    {
        var scopeManager = new Mock<IScopeManager>();
        scopeManager
            .Setup(m => m.TryGet(TestTenant.Matched, It.IsAny<string>(), out It.Ref<ScopeDefinition?>.IsAny))
            .Returns(new TryGetCallback((TenantDefinition _, string scope, out ScopeDefinition? definition) =>
            {
                definition = new ScopeDefinition(scope);
                return true;
            }));
        var context = new DeviceAuthorizationValidationContext(
            new DeviceAuthorizationRequest { Scope = [Scopes.OfflineAccess] },
            new ClientRequest { ClientId = "device-client" })
        {
            ClientInfo = new ClientInfo("device-client")
            {
                OfflineAccess = OfflineAccess.ConsentRequired,
                AllowedGrantTypes = [GrantTypes.DeviceAuthorization],
                DefaultScope = [Scopes.Profile],
                RequireScope = requireScope,
            },
        };

        var result = await new ScopeValidator(scopeManager.Object).ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Equal(error, result?.Error);
        Assert.Equal(requireScope ? null : Scopes.Profile, context.Scope is [var served] ? served.Scope : null);
    }

    // RFC 6749 section 3.3: a client required to name its scope is refused invalid_scope when it names none.
    [Theory]
    [InlineData(false, null)]
    [InlineData(true, ErrorCodes.InvalidScope)]
    public async Task ARequestNamingNoScope_IsServedWithTheDefaultOrRefused(bool requireScope, string? error)
    {
        var scopeManager = new Mock<IScopeManager>();
        scopeManager
            .Setup(m => m.TryGet(TestTenant.Matched, It.IsAny<string>(), out It.Ref<ScopeDefinition?>.IsAny))
            .Returns(new TryGetCallback((TenantDefinition _, string scope, out ScopeDefinition? definition) =>
            {
                definition = new ScopeDefinition(scope);
                return true;
            }));
        var validator = new ScopeValidator(scopeManager.Object);
        var context = new DeviceAuthorizationValidationContext(
            new DeviceAuthorizationRequest(), new ClientRequest { ClientId = "device-client" })
        {
            ClientInfo = new ClientInfo("device-client") { DefaultScope = [Scopes.Profile], RequireScope = requireScope },
        };

        var result = await validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Equal(error, result?.Error);
        Assert.Equal(requireScope ? null : Scopes.Profile, context.Scope is [var served] ? served.Scope : null);
    }
}
