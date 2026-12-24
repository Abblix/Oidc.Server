// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Linq;
using System.Threading.Tasks;
using Abblix.DependencyInjection;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Endpoints.Token.Validation;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.ResourceIndicators;
using Abblix.Oidc.Server.Features.ScopeManagement;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Model;
using Microsoft.Extensions.DependencyInjection;
using Moq;
using Xunit;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Token.Validation;

/// <summary>
/// Unit tests for <see cref="ScopeValidator"/> verifying scope validation
/// for token requests per OAuth 2.0 specification.
/// </summary>
public class ScopeValidatorTests
{
    private readonly Mock<IScopeManager> _scopeManager;
    private readonly ScopeValidator _validator;

    public ScopeValidatorTests()
    {
        _scopeManager = new Mock<IScopeManager>(MockBehavior.Strict);
        _validator = new ScopeValidator(_scopeManager.Object);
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
            ClientInfo = new ClientInfo("test-client"),
        };
        if (resources != null)
        {
            context.Resources = resources;
        }
        return context;
    }

    /// <summary>
    /// Helper to setup TryGet mock for a collection of scopes.
    /// </summary>
    private void SetupScopeManagerForScopes(params string[] scopes)
    {
        foreach (var scope in scopes)
        {
            var scopeDef = new ScopeDefinition(scope);
            _scopeManager
                .Setup(m => m.TryGet(scope, out It.Ref<ScopeDefinition?>.IsAny))
                .Returns(new ScopeManagerTryGetCallback((string s, out ScopeDefinition? def) =>
                {
                    def = scopeDef;
                    return true;
                }));
        }
    }

    private delegate bool ScopeManagerTryGetCallback(
        string scope,
        out ScopeDefinition? definition);

    /// <summary>
    /// Verifies successful validation with valid scopes.
    /// Per OAuth 2.0, scopes must be validated against scope manager.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_WithValidScopes_ShouldSucceed()
    {
        // Arrange
        var context = CreateContext(scope: ["read", "write"]);
        SetupScopeManagerForScopes("read", "write");

        // Act
        var error = await _validator.ValidateAsync(context, TestContext.Current.CancellationToken);

        // Assert
        Assert.Null(error);
        Assert.Equal(2, context.Scope.Length);
        Assert.Contains(context.Scope, s => s.Scope == "read");
        Assert.Contains(context.Scope, s => s.Scope == "write");
    }

    /// <summary>
    /// Verifies error when scope validation fails.
    /// Per OAuth 2.0, invalid scopes must be rejected.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_WhenScopeValidationFails_ShouldReturnError()
    {
        // Arrange
        var context = CreateContext(scope: ["invalid_scope"]);

        // Don't setup TryGet for "invalid_scope", so it returns false by default
        _scopeManager
            .Setup(m => m.TryGet("invalid_scope", out It.Ref<ScopeDefinition?>.IsAny))
            .Returns(false);

        // Act
        var error = await _validator.ValidateAsync(context, TestContext.Current.CancellationToken);

        // Assert
        Assert.NotNull(error);
        Assert.Equal(ErrorCodes.InvalidScope, error.Error);
        Assert.Contains("not available", error.ErrorDescription);
    }

    /// <summary>
    /// Verifies scope manager receives correct scope requests via TryGet.
    /// Manager should be called for each scope in the context.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_ShouldPassCorrectParametersToScopeManager()
    {
        // Arrange
        var scopes = new[] { TestConstants.DefaultScope, "profile", "email" };
        var context = CreateContext(scope: scopes);
        SetupScopeManagerForScopes(TestConstants.DefaultScope, "profile", "email");

        // Act
        await _validator.ValidateAsync(context, TestContext.Current.CancellationToken);

        // Assert
        _scopeManager.Verify(m => m.TryGet(TestConstants.DefaultScope, out It.Ref<ScopeDefinition?>.IsAny), Times.Once);
        _scopeManager.Verify(m => m.TryGet("profile", out It.Ref<ScopeDefinition?>.IsAny), Times.Once);
        _scopeManager.Verify(m => m.TryGet("email", out It.Ref<ScopeDefinition?>.IsAny), Times.Once);
    }

    /// <summary>
    /// Verifies context.Scope is set correctly on success.
    /// Validated scope definitions should be assigned to context.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_OnSuccess_ShouldSetScopeInContext()
    {
        // Arrange
        var context = CreateContext(scope: [TestConstants.DefaultScope, "profile"]);
        SetupScopeManagerForScopes(TestConstants.DefaultScope, "profile");

        // Act
        await _validator.ValidateAsync(context, TestContext.Current.CancellationToken);

        // Assert
        Assert.Equal(2, context.Scope.Length);
        Assert.Contains(context.Scope, s => s.Scope == TestConstants.DefaultScope);
        Assert.Contains(context.Scope, s => s.Scope == "profile");
    }

    /// <summary>
    /// Verifies error description is generated when scope is not available.
    /// Extension method generates "The scope is not available" message.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_ShouldPropagateErrorDescription()
    {
        // Arrange
        var context = CreateContext(scope: ["admin"]);

        _scopeManager
            .Setup(m => m.TryGet("admin", out It.Ref<ScopeDefinition?>.IsAny))
            .Returns(false);

        // Act
        var error = await _validator.ValidateAsync(context, TestContext.Current.CancellationToken);

        // Assert
        Assert.NotNull(error);
        Assert.Contains("not available", error.ErrorDescription);
    }

    /// <summary>
    /// Verifies validation with empty resources array.
    /// Scopes should still be validated via scope manager.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_WithEmptyResources_ShouldWork()
    {
        // Arrange
        var context = CreateContext(scope: ["read"], resources: []);
        SetupScopeManagerForScopes("read");

        // Act
        var error = await _validator.ValidateAsync(context, TestContext.Current.CancellationToken);

        // Assert
        Assert.Null(error);
        Assert.Single(context.Scope);
        Assert.Equal("read", context.Scope[0].Scope);
    }

    /// <summary>
    /// Verifies validation with multiple scopes.
    /// Validator should handle multiple scope values.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_WithMultipleScopes_ShouldValidateAll()
    {
        // Arrange
        var scopes = new[] { TestConstants.DefaultScope, "profile", "email", "address", "phone" };
        var context = CreateContext(scope: scopes);
        SetupScopeManagerForScopes(scopes);

        // Act
        var error = await _validator.ValidateAsync(context, TestContext.Current.CancellationToken);

        // Assert
        Assert.Null(error);
        Assert.Equal(5, context.Scope.Length);
        foreach (var scopeName in scopes)
        {
            Assert.Contains(context.Scope, s => s.Scope == scopeName);
        }
    }

    /// <summary>
    /// Verifies validation with empty scope array.
    /// Per OAuth 2.0, TokenRequest.Scope defaults to empty array, not null.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_WithNullScope_ShouldWork()
    {
        // Arrange
        var context = CreateContext(scope: []);
        // No need to setup scope manager for empty scopes

        // Act
        var error = await _validator.ValidateAsync(context, TestContext.Current.CancellationToken);

        // Assert
        Assert.Null(error);
        Assert.Empty(context.Scope);
    }

    /// <summary>
    /// Verifies scope manager TryGet is called once per scope.
    /// Each scope should be looked up exactly once.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_ShouldCallScopeManagerOnce()
    {
        // Arrange
        var context = CreateContext(scope: ["read"]);
        SetupScopeManagerForScopes("read");

        // Act
        await _validator.ValidateAsync(context, TestContext.Current.CancellationToken);

        // Assert
        _scopeManager.Verify(
            m => m.TryGet("read", out It.Ref<ScopeDefinition?>.IsAny),
            Times.Once);
    }

    /// <summary>
    /// A grant the request itself authorizes is judged before it is built, one authorized earlier once it is known, by
    /// the resources it holds when the request names none.
    /// </summary>
    [Theory]
    [InlineData(GrantTypes.JwtBearer, true)]
    [InlineData(GrantTypes.ClientCredentials, true)]
    [InlineData(GrantTypes.Password, true)]
    [InlineData(GrantTypes.TokenExchange, true)]
    [InlineData(GrantTypes.AuthorizationCode, false)]
    [InlineData(GrantTypes.RefreshToken, false)]
    public async Task AScopeNoOneDeclares_IsRefusedByTheValidatorOwningTheGrant(string grantType, bool beforeTheGrant)
    {
        var orders = Resource("orders");
        var context = GrantedContext(grantType, ["orders.read", "unknown"], [orders]);
        context.Resources = beforeTheGrant ? [orders] : [];

        var refusal = await JudgeInOrderAsync(context, orders);
        var before = await _validator.ValidateAsync(context, TestContext.Current.CancellationToken);

        Assert.Equal(ErrorCodes.InvalidScope, refusal?.Error);
        Assert.Equal(beforeTheGrant ? ErrorCodes.InvalidScope : null, before?.Error);
    }

    /// <summary>
    /// The scope a refresh names is judged against the resources it names, not against all its grant holds, and is
    /// accepted by name, a scope only a resource declares included.
    /// </summary>
    [Theory]
    [InlineData("orders.read", true)]
    [InlineData("payments.read", false)]
    public async Task AScopeOfAResourceTheRequestDoesNotName_IsRefused(string scope, bool accepted)
    {
        var (orders, payments) = (Resource("orders"), Resource("payments"));
        var context = GrantedContext(GrantTypes.RefreshToken, [scope], [orders, payments]);
        context.Resources = [orders];

        var error = await JudgeInOrderAsync(context, orders, payments);

        Assert.Equal(accepted ? null : ErrorCodes.InvalidScope, error?.Error);
        if (accepted)
            Assert.Equal(scope, Assert.Single(context.Scope).Scope);
    }

    /// <summary>
    /// The grant holds the name of the definition a host's scope manager answers a scope with, so the scope is held to
    /// the grant by that name.
    /// </summary>
    [Theory]
    [InlineData(GrantTypes.AuthorizationCode, "payment", null)]
    [InlineData(GrantTypes.RefreshToken, "payment", null)]
    [InlineData(GrantTypes.AuthorizationCode, Scopes.Profile, ErrorCodes.InvalidScope)]
    [InlineData(GrantTypes.RefreshToken, Scopes.Profile, ErrorCodes.InvalidScope)]
    public async Task ADefinitionNamedOtherwiseThanTheScope_IsHeldToTheGrantByItsName(
        string grantType, string granted, string? error)
    {
        var context = GrantedContext(grantType, ["payment:123"], [], granted);
        var payment = new ScopeDefinition("payment");
        _scopeManager.Setup(m => m.TryGet("payment:123", out payment)).Returns(true);

        Assert.Equal(error, (await JudgeInOrderAsync(context))?.Error);

        if (error is null)
            Assert.Same(payment, Assert.Single(context.Scope));
    }

    /// <summary>
    /// A request redeeming a device code or a backchannel request defines no scope (RFC 8628 section 3.4, CIBA Core 1.0
    /// section 10.1), so one it names is neither judged nor accepted.
    /// </summary>
    [Theory]
    [InlineData(GrantTypes.DeviceAuthorization)]
    [InlineData(GrantTypes.Ciba)]
    public async Task AScopeOfARequestDefiningNone_IsIgnored(string grantType)
    {
        var orders = Resource("orders");
        var context = GrantedContext(grantType, ["unknown", "orders.read"], [orders]);

        var error = await JudgeInOrderAsync(context, orders);

        Assert.Null(error);
        Assert.Empty(context.Scope);
    }

    private static ResourceDefinition Resource(string name)
        => new(new Uri($"https://{name}.example.com"), new ScopeDefinition($"{name}.read"));

    private static TokenValidationContext GrantedContext(
        string grantType, string[] scope, ResourceDefinition[] granted, params string[] grantedScope)
        => new(new TokenRequest { GrantType = grantType, Scope = scope }, new ClientRequest())
        {
            ClientInfo = new ClientInfo("test-client"),
            AuthorizedGrant = new AuthorizedGrant(
                new AuthSession("user", "session", DateTimeOffset.UnixEpoch, "local"),
                new AuthorizationContext(
                    "test-client",
                    [
                        .. grantedScope,
                        .. from resource in granted from definition in resource.Scopes select definition.Scope,
                    ],
                    null,
                    [.. from resource in granted select resource.Resource])),
        };

    /// <summary>
    /// Runs the validators in the order the container has them, without those resolving what the test supplies.
    /// </summary>
    private async Task<OidcError?> JudgeInOrderAsync(TokenValidationContext context, params ResourceDefinition[] known)
    {
        _scopeManager
            .Setup(m => m.TryGet(It.Is<string>(scope => scope != "payment:123"), out It.Ref<ScopeDefinition?>.IsAny))
            .Returns(false);
        var resourceManager = new Mock<IResourceManager>(MockBehavior.Strict);
        foreach (var definition in known)
        {
            var found = definition;
            resourceManager.Setup(m => m.TryGet(definition.Resource, out found)).Returns(true);
        }

        var services = new ServiceCollection();
        services.AddTokenContextValidators();
        services.AddSingleton(_scopeManager.Object);
        services.AddSingleton(resourceManager.Object);
        services.Decompose<ITokenContextValidator>()
            .Remove<ResourceValidator>()
            .Remove<ClientValidator>()
            .Remove<AuthorizationGrantValidator>()
            .Remove<RevokedSessionValidator>()
            .Remove<DPoPTokenEndpointValidator>()
            .Remove<DPoPBindingValidator>();

        await using var provider = services.BuildServiceProvider();
        return await provider.GetRequiredService<ITokenContextValidator>()
            .ValidateAsync(context, TestContext.Current.CancellationToken);
    }
}
