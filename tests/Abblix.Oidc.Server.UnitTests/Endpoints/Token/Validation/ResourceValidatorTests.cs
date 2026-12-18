// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Features.ClientInformation;
using System;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Token.Validation;
using Abblix.Oidc.Server.Features.ResourceIndicators;
using Abblix.Oidc.Server.Model;
using Moq;
using Xunit;
using Abblix.Oidc.Server.Features.MultiTenancy;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Token.Validation;

public class ResourceValidatorTests
{
    private static readonly Uri Resource1 = new("https://api1.example.com");
    private static readonly Uri Resource2 = new("https://api2.example.com");
    private static readonly Uri UnknownResource = new("https://unknown.example.com");

    private readonly Mock<IResourceManager> _resourceManager;
    private readonly ResourceValidator _validator;

    // Delegate for mocking out parameter behavior
    private delegate bool TryGetCallback(TenantDefinition tenant, Uri resource,
        out ResourceDefinition? definition);

    public ResourceValidatorTests()
    {
        _resourceManager = new Mock<IResourceManager>(MockBehavior.Strict);
        _validator = new ResourceValidator(_resourceManager.Object);
    }

    private static TokenValidationContext CreateContext(
        Uri[]? resources = null,
        string[]? scope = null)
    {
        var tokenRequest = new TokenRequest
        {
            Resources = resources,
            Scope = scope!,
        };
        var clientRequest = new ClientRequest();
        return new TokenValidationContext(tokenRequest, clientRequest) { Clients = Mock.Of<IClientInfoProvider>() };
    }

    [Fact]
    public async Task ARequestNamingNoScope_IsGivenTheResourceOfTheClientsDefault()
    {
        var tenant = new TestIssuer
        {
            InferResourceFromScope = true,
            Resources = [new ResourceDefinition(Resource1, new ScopeDefinition("orders.read"))],
        }.ToTenant();
        var context = new TokenValidationContext(
            new TokenRequest { GrantType = GrantTypes.ClientCredentials, Scope = [] },
            new ClientRequest())
        {
            Clients = Mock.Of<IClientInfoProvider>(),
            ClientInfo = new ClientInfo("test-client") { AllowedScopes = ["orders.read"], DefaultScope = ["orders.read"] },
        };

        var result = await new ResourceValidator(SingleIssuer.ResourceManager())
            .ValidateAsync(tenant, context, TestContext.Current.CancellationToken);

        Assert.Null(result);
        Assert.Equal(Resource1, Assert.Single(context.Request.Resources ?? []));
        Assert.Equal("orders.read", Assert.Single(Assert.Single(context.Resources).Scopes).Scope);
    }

    [Fact]
    public async Task ValidateAsync_WithoutResources_ShouldSucceed()
    {
        var context = CreateContext(resources: null, scope: ["read"]);

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context, TestContext.Current.CancellationToken);

        Assert.Null(error);
        _resourceManager.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task ValidateAsync_WithEmptyResources_ShouldSucceed()
    {
        var context = CreateContext(resources: [], scope: ["read"]);

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context, TestContext.Current.CancellationToken);

        Assert.Null(error);
        _resourceManager.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task ValidateAsync_WithValidResource_ShouldSucceed()
    {
        var context = CreateContext(
            resources: [Resource1],
            scope: ["read", "write"]);
        var resourceDefinition = new ResourceDefinition(Resource1, new ScopeDefinition("read"));

        _resourceManager
            .Setup(m => m.TryGet(TestTenant.Matched, Resource1, out It.Ref<ResourceDefinition?>.IsAny))
            .Returns(new TryGetCallback((TenantDefinition _, Uri r, out ResourceDefinition? def) =>
            {
                def = resourceDefinition;
                return true;
            }));

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context, TestContext.Current.CancellationToken);

        Assert.Null(error);
        Assert.NotNull(context.Resources);
        Assert.Single(context.Resources);
        Assert.Equal(Resource1, context.Resources[0].Resource);
    }

    [Fact]
    public async Task ValidateAsync_WithUnknownResource_ShouldReturnError()
    {
        var context = CreateContext(
            resources: [UnknownResource],
            scope: ["read"]);

        _resourceManager
            .Setup(m => m.TryGet(TestTenant.Matched, UnknownResource, out It.Ref<ResourceDefinition?>.IsAny))
            .Returns(new TryGetCallback((TenantDefinition _, Uri r, out ResourceDefinition? def) =>
            {
                def = null;
                return false;
            }));

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context, TestContext.Current.CancellationToken);

        Assert.NotNull(error);
        Assert.Equal(ErrorCodes.InvalidTarget, error.Error);
        Assert.Contains("unknown", error.ErrorDescription, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task ValidateAsync_OnValidationFailure_ShouldReturnInvalidTargetError()
    {
        var context = CreateContext(
            resources: [UnknownResource],
            scope: ["read"]);

        _resourceManager
            .Setup(m => m.TryGet(TestTenant.Matched, UnknownResource, out It.Ref<ResourceDefinition?>.IsAny))
            .Returns(new TryGetCallback((TenantDefinition _, Uri r, out ResourceDefinition? def) =>
            {
                def = null;
                return false;
            }));

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context, TestContext.Current.CancellationToken);

        Assert.NotNull(error);
        Assert.Equal(ErrorCodes.InvalidTarget, error.Error);
    }

    [Fact]
    public async Task ValidateAsync_OnSuccess_ShouldSetResourcesInContext()
    {
        var context = CreateContext(resources: [Resource1], scope: ["read"]);
        var resourceDefinition = new ResourceDefinition(Resource1);

        _resourceManager
            .Setup(m => m.TryGet(TestTenant.Matched, Resource1, out It.Ref<ResourceDefinition?>.IsAny))
            .Returns(new TryGetCallback((TenantDefinition _, Uri r, out ResourceDefinition? def) =>
            {
                def = resourceDefinition;
                return true;
            }));

        await _validator.ValidateAsync(SingleIssuer.Tenant, context, TestContext.Current.CancellationToken);

        Assert.Equal(new[] { resourceDefinition }, context.Resources);
        Assert.Equal(Resource1, context.Resources[0].Resource);
    }

    [Fact]
    public async Task ValidateAsync_WithMultipleResources_ShouldValidateAll()
    {
        var resources = new[] { Resource1, Resource2 };
        var context = CreateContext(resources, ["read", "write"]);
        var resourceDef1 = new ResourceDefinition(Resource1);
        var resourceDef2 = new ResourceDefinition(Resource2);

        _resourceManager
            .Setup(m => m.TryGet(TestTenant.Matched, Resource1, out It.Ref<ResourceDefinition?>.IsAny))
            .Returns(new TryGetCallback((TenantDefinition _, Uri r, out ResourceDefinition? def) =>
            {
                def = resourceDef1;
                return true;
            }));
        _resourceManager
            .Setup(m => m.TryGet(TestTenant.Matched, Resource2, out It.Ref<ResourceDefinition?>.IsAny))
            .Returns(new TryGetCallback((TenantDefinition _, Uri r, out ResourceDefinition? def) =>
            {
                def = resourceDef2;
                return true;
            }));

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context, TestContext.Current.CancellationToken);

        Assert.Null(error);
        Assert.Equal(2, context.Resources.Length);
    }

    [Fact]
    public async Task ValidateAsync_ShouldCallTryGetForEachResource()
    {
        var resources = new[] { Resource1, Resource2 };
        var context = CreateContext(resources, ["read", "write"]);
        var resourceDef1 = new ResourceDefinition(Resource1);
        var resourceDef2 = new ResourceDefinition(Resource2);

        _resourceManager
            .Setup(m => m.TryGet(TestTenant.Matched, Resource1, out It.Ref<ResourceDefinition?>.IsAny))
            .Returns(new TryGetCallback((TenantDefinition _, Uri r, out ResourceDefinition? def) =>
            {
                def = resourceDef1;
                return true;
            }));
        _resourceManager
            .Setup(m => m.TryGet(TestTenant.Matched, Resource2, out It.Ref<ResourceDefinition?>.IsAny))
            .Returns(new TryGetCallback((TenantDefinition _, Uri r, out ResourceDefinition? def) =>
            {
                def = resourceDef2;
                return true;
            }));

        await _validator.ValidateAsync(SingleIssuer.Tenant, context, TestContext.Current.CancellationToken);

        _resourceManager.Verify(
            m => m.TryGet(TestTenant.Matched, Resource1, out It.Ref<ResourceDefinition?>.IsAny),
            Times.Once);
        _resourceManager.Verify(
            m => m.TryGet(TestTenant.Matched, Resource2, out It.Ref<ResourceDefinition?>.IsAny),
            Times.Once);
    }

    [Fact]
    public async Task ValidateAsync_WithEmptyScope_ShouldWork()
    {
        var context = CreateContext(resources: [Resource1], scope: []);
        var resourceDefinition = new ResourceDefinition(Resource1);

        _resourceManager
            .Setup(m => m.TryGet(TestTenant.Matched, Resource1, out It.Ref<ResourceDefinition?>.IsAny))
            .Returns(new TryGetCallback((TenantDefinition _, Uri r, out ResourceDefinition? def) =>
            {
                def = resourceDefinition;
                return true;
            }));

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context, TestContext.Current.CancellationToken);

        Assert.Null(error);
    }
}
