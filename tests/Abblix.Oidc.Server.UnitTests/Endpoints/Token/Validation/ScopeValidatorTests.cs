// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Threading.Tasks;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Token.Validation;
using System;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.ResourceIndicators;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Features.ScopeManagement;
using Abblix.Oidc.Server.Model;
using Moq;
using Xunit;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Abblix.Oidc.Server.Features.MultiTenancy;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Token.Validation;

public class ScopeValidatorTests
{
    private readonly Mock<IScopeManager> _scopeManager;
    private readonly ScopeValidator _validator;
    private readonly GrantedScopeValidator _grantedValidator;

    public ScopeValidatorTests()
    {
        _scopeManager = new Mock<IScopeManager>(MockBehavior.Strict);
        _validator = new ScopeValidator(_scopeManager.Object);
        _grantedValidator = new GrantedScopeValidator(_scopeManager.Object, Mock.Of<IResourceManager>(MockBehavior.Strict));
    }

    private static TokenValidationContext CreateContext(
        string[] scope,
        ResourceDefinition[]? resources = null)
    {
        var tokenRequest = new TokenRequest
        {
            Scope = scope,
        };
        var clientRequest = new ClientRequest();
        var context = new TokenValidationContext(tokenRequest, clientRequest)
        {
            Clients = Mock.Of<IClientInfoProvider>(),
            ClientInfo = new ClientInfo("test-client"),
            AuthorizedGrant = GrantFor(scope),
        };
        if (resources != null)
        {
            context.Resources = resources;
        }
        return context;
    }

    private void SetupScopeManagerForScopes(params string[] scopes)
    {
        foreach (var scope in scopes)
        {
            var scopeDef = new ScopeDefinition(scope);
            _scopeManager
                .Setup(m => m.TryGet(TestTenant.Matched, scope, out It.Ref<ScopeDefinition?>.IsAny))
                .Returns(new ScopeManagerTryGetCallback((TenantDefinition _, string s, out ScopeDefinition? def) =>
                {
                    def = scopeDef;
                    return true;
                }));
        }
    }

    private delegate bool ScopeManagerTryGetCallback(TenantDefinition tenant, string scope,
        out ScopeDefinition? definition);

    [Fact]
    public async Task ValidateAsync_WithValidScopes_ShouldSucceed()
    {
        var context = CreateContext(scope: ["read", "write"]);
        SetupScopeManagerForScopes("read", "write");

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context, TestContext.Current.CancellationToken);

        Assert.Null(error);
        Assert.Equal(2, context.Scope.Length);
        Assert.Contains(context.Scope, s => s.Scope == "read");
        Assert.Contains(context.Scope, s => s.Scope == "write");
    }

    [Fact]
    public async Task ValidateAsync_WhenScopeValidationFails_ShouldReturnError()
    {
        var context = CreateContext(scope: ["invalid_scope"]);

        _scopeManager
            .Setup(m => m.TryGet(TestTenant.Matched, "invalid_scope", out It.Ref<ScopeDefinition?>.IsAny))
            .Returns(false);

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context, TestContext.Current.CancellationToken);

        Assert.NotNull(error);
        Assert.Equal(ErrorCodes.InvalidScope, error.Error);
        Assert.Contains("not available", error.ErrorDescription);
    }

    [Fact]
    public async Task ValidateAsync_ShouldPassCorrectParametersToScopeManager()
    {
        var scopes = new[] { TestConstants.DefaultScope, Scopes.Profile, Scopes.Email };
        var context = CreateContext(scope: scopes);
        SetupScopeManagerForScopes(TestConstants.DefaultScope, Scopes.Profile, Scopes.Email);

        await _validator.ValidateAsync(SingleIssuer.Tenant, context, TestContext.Current.CancellationToken);

        _scopeManager.Verify(m => m.TryGet(TestTenant.Matched, TestConstants.DefaultScope, out It.Ref<ScopeDefinition?>.IsAny), Times.Once);
        _scopeManager.Verify(m => m.TryGet(TestTenant.Matched, Scopes.Profile, out It.Ref<ScopeDefinition?>.IsAny), Times.Once);
        _scopeManager.Verify(m => m.TryGet(TestTenant.Matched, Scopes.Email, out It.Ref<ScopeDefinition?>.IsAny), Times.Once);
    }

    [Fact]
    public async Task ValidateAsync_OnSuccess_ShouldSetScopeInContext()
    {
        var context = CreateContext(scope: [TestConstants.DefaultScope, Scopes.Profile]);
        SetupScopeManagerForScopes(TestConstants.DefaultScope, Scopes.Profile);

        await _validator.ValidateAsync(SingleIssuer.Tenant, context, TestContext.Current.CancellationToken);

        Assert.Equal(2, context.Scope.Length);
        Assert.Contains(context.Scope, s => s.Scope == TestConstants.DefaultScope);
        Assert.Contains(context.Scope, s => s.Scope == Scopes.Profile);
    }

    [Fact]
    public async Task ValidateAsync_ShouldPropagateErrorDescription()
    {
        var context = CreateContext(scope: ["admin"]);

        _scopeManager
            .Setup(m => m.TryGet(TestTenant.Matched, "admin", out It.Ref<ScopeDefinition?>.IsAny))
            .Returns(false);

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context, TestContext.Current.CancellationToken);

        Assert.NotNull(error);
        Assert.Contains("not available", error.ErrorDescription);
    }

    [Fact]
    public async Task ValidateAsync_WithEmptyResources_ShouldWork()
    {
        var context = CreateContext(scope: ["read"], resources: []);
        SetupScopeManagerForScopes("read");

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context, TestContext.Current.CancellationToken);

        Assert.Null(error);
        Assert.Single(context.Scope);
        Assert.Equal("read", context.Scope[0].Scope);
    }

    [Fact]
    public async Task ValidateAsync_WithMultipleScopes_ShouldValidateAll()
    {
        var scopes = new[] { TestConstants.DefaultScope, Scopes.Profile, Scopes.Email, Scopes.Address, Scopes.Phone };
        var context = CreateContext(scope: scopes);
        SetupScopeManagerForScopes(scopes);

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context, TestContext.Current.CancellationToken);

        Assert.Null(error);
        Assert.Equal(5, context.Scope.Length);
        foreach (var scopeName in scopes)
        {
            Assert.Contains(context.Scope, s => s.Scope == scopeName);
        }
    }

    [Fact]
    public async Task ValidateAsync_WithNullScope_ShouldWork()
    {
        var context = CreateContext(scope: []);

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context, TestContext.Current.CancellationToken);

        Assert.Null(error);
        Assert.Empty(context.Scope);
    }

    [Fact]
    public async Task ValidateAsync_ShouldCallScopeManagerOnce()
    {
        var context = CreateContext(scope: ["read"]);
        SetupScopeManagerForScopes("read");

        await _validator.ValidateAsync(SingleIssuer.Tenant, context, TestContext.Current.CancellationToken);

        _scopeManager.Verify(
            m => m.TryGet(TestTenant.Matched, "read", out It.Ref<ScopeDefinition?>.IsAny),
            Times.Once);
    }

    private static TokenValidationContext ContextOf(string grantType, ClientInfo client) => new(
        new TokenRequest { GrantType = grantType, Scope = [] }, new ClientRequest())
    {
        Clients = Mock.Of<IClientInfoProvider>(),
        ClientInfo = client,
        AuthorizedGrant = GrantFor([]),
    };

    // Both scope validators in the token endpoint's order, each judging the grants it owns
    private async Task<OidcError?> JudgeAsync(TokenValidationContext context)
        => await _validator.ValidateAsync(SingleIssuer.Tenant, context, TestContext.Current.CancellationToken) ??
           await _grantedValidator.ValidateAsync(SingleIssuer.Tenant, context, TestContext.Current.CancellationToken);

    private static AuthorizedGrant GrantFor(string[] scope) => new(
        new AuthSession("user", "session", DateTimeOffset.UnixEpoch, "local"),
        new AuthorizationContext("test-client", scope, null));

    // RFC 6749 section 3.3: a client-only grant naming no scope gets the client's default, not everything it is
    // allowed, and that default is held to the allowed set like a scope the request named
    [Theory]
    [InlineData(GrantTypes.ClientCredentials)]
    [InlineData(GrantTypes.Password)]
    [InlineData(GrantTypes.JwtBearer)]
    public async Task ARequestNamingNoScope_IsServedWithTheClientsDefault(string grantType)
    {
        var context = ContextOf(
            grantType, new ClientInfo("test-client") { AllowedScopes = ["read", "write"], DefaultScope = ["read"] });
        SetupScopeManagerForScopes("read");

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context, TestContext.Current.CancellationToken);

        Assert.Null(error);
        Assert.Equal("read", Assert.Single(context.Scope).Scope);
    }

    [Fact]
    public async Task ARequestNamingNoScope_OfAClientWithNoDefault_IsServedWithNoScope()
    {
        var context = ContextOf(GrantTypes.ClientCredentials, new ClientInfo("test-client") { AllowedScopes = ["read"] });

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context, TestContext.Current.CancellationToken);

        Assert.Null(error);
        Assert.Empty(context.Scope);
    }

    // invalid_scope is the other answer RFC 6749 section 3.3 allows to a request naming no scope
    [Theory]
    [InlineData(GrantTypes.ClientCredentials)]
    [InlineData(GrantTypes.Password)]
    [InlineData(GrantTypes.JwtBearer)]
    public async Task ARequestNamingNoScope_OfAClientRequiredToNameOne_IsRefused(string grantType)
    {
        var context = ContextOf(grantType, new ClientInfo("test-client") { DefaultScope = ["read"], RequireScope = true });

        var error = await JudgeAsync(context);

        Assert.Equal(ErrorCodes.InvalidScope, error?.Error);
    }

    // An offline_access the client may not receive a refresh token for is no scope at all, so the default applies, or
    // invalid_scope for a client required to name one
    [Theory]
    [InlineData(GrantTypes.Password, false, null)]
    [InlineData(GrantTypes.JwtBearer, false, null)]
    [InlineData(GrantTypes.ClientCredentials, false, null)]
    [InlineData(GrantTypes.Password, true, ErrorCodes.InvalidScope)]
    public async Task ARequestNamingOnlyAnOfflineAccessTheClientMayNotReceive_NamesNoScope(
        string grantType, bool requireScope, string? expectedError)
    {
        var context = new TokenValidationContext(
            new TokenRequest { GrantType = grantType, Scope = [Scopes.OfflineAccess] }, new ClientRequest())
        {
            Clients = Mock.Of<IClientInfoProvider>(),
            ClientInfo = new ClientInfo("test-client")
            {
                AllowedGrantTypes = [grantType],
                AllowedScopes = ["read", Scopes.OfflineAccess],
                DefaultScope = ["read", Scopes.OfflineAccess],
                RequireScope = requireScope,
            },
            AuthorizedGrant = GrantFor([]),
        };
        SetupScopeManagerForScopes("read", Scopes.OfflineAccess);

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context, TestContext.Current.CancellationToken);

        Assert.Equal(expectedError, error?.Error);
        if (expectedError is null)
            Assert.Equal("read", Assert.Single(context.Scope).Scope);
    }

    [Fact]
    public async Task ARequestNamingOnlyOfflineAccess_FromAClientThatMayReceiveIt_IsServedWithIt()
    {
        var context = new TokenValidationContext(
            new TokenRequest { GrantType = GrantTypes.Password, Scope = [Scopes.OfflineAccess] }, new ClientRequest())
        {
            Clients = Mock.Of<IClientInfoProvider>(),
            ClientInfo = new ClientInfo("test-client")
            {
                AllowedGrantTypes = [GrantTypes.Password, GrantTypes.RefreshToken],
                AllowedScopes = ["read", Scopes.OfflineAccess],
                DefaultScope = ["read"],
            },
            AuthorizedGrant = GrantFor([]),
        };
        SetupScopeManagerForScopes("read", Scopes.OfflineAccess);

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context, TestContext.Current.CancellationToken);

        Assert.Null(error);
        Assert.Equal(Scopes.OfflineAccess, Assert.Single(context.Scope).Scope);
    }

    [Theory]
    [InlineData(GrantTypes.AuthorizationCode)]
    [InlineData(GrantTypes.RefreshToken)]
    [InlineData(GrantTypes.TokenExchange)]
    [InlineData(GrantTypes.DeviceAuthorization)]
    [InlineData(GrantTypes.Ciba)]
    public async Task ARequestOfAGrantCarryingItsScope_IsNotGivenTheDefault(string grantType)
    {
        var context = ContextOf(grantType, new ClientInfo("test-client") { DefaultScope = ["read"], RequireScope = true });

        var error = await JudgeAsync(context);

        Assert.Null(error);
        Assert.Empty(context.Scope);
    }
}
