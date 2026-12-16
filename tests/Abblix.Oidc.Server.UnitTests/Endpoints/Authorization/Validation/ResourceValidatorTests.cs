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
using Abblix.Oidc.Server.Endpoints.Authorization.Validation;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.ResourceIndicators;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Moq;
using Xunit;
using Abblix.Oidc.Server.Features.MultiTenancy;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Authorization.Validation;

public class ResourceValidatorTests
{
    private const string ClientId = TestConstants.DefaultClientId;
    private static readonly Uri Resource1 = new("https://api1.example.com");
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

    private static AuthorizationValidationContext CreateContext(
        Uri[]? resources = null,
        string[]? scopes = null)
    {
        var request = new AuthorizationRequest
        {
            ClientId = ClientId,
            ResponseType = [ResponseTypes.Code],
            RedirectUri = new Uri("https://client.example.com/callback"),
            Scope = scopes ?? [Scopes.OpenId],
            Resources = resources,
        };

        var clientInfo = new ClientInfo(ClientId);

        return new AuthorizationValidationContext(request)
        {
            Clients = Mock.Of<IClientInfoProvider>(),
            ClientInfo = clientInfo,
        };
    }

    // A request naming no scope is judged with the client's default, which must stay on the named resource.
    [Fact]
    public async Task ARequestNamingNoScope_KeepsTheResourceScopesOfTheClientsDefault()
    {
        var tenant = new TestIssuer { Resources = [new ResourceDefinition(Resource1, new ScopeDefinition("orders.read"))] }
            .ToTenant();
        var context = CreateContext(resources: [Resource1], scopes: []);
        context.ClientInfo = new ClientInfo(ClientId) { AllowedScopes = ["orders.read"], DefaultScope = ["orders.read"] };

        var result = await new ResourceValidator(SingleIssuer.ResourceManager()).ValidateAsync(tenant, context);

        Assert.Null(result);
        Assert.Equal("orders.read", Assert.Single(Assert.Single(context.Resources).Scopes).Scope);
    }

    [Fact]
    public async Task ValidateAsync_WithoutResources_ShouldSucceed()
    {
        var context = CreateContext(resources: null);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        _resourceManager.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task ValidateAsync_WithEmptyResourcesArray_ShouldSucceed()
    {
        var context = CreateContext(resources: []);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        _resourceManager.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task ValidateAsync_WithValidResource_ShouldSucceed()
    {
        var resources = new[] { Resource1 };
        var scopes = new[] { Scopes.OpenId, "read" };
        var resourceDefinition = new ResourceDefinition(Resource1, new ScopeDefinition("read"));

        _resourceManager
            .Setup(m => m.TryGet(TestTenant.Matched, Resource1, out It.Ref<ResourceDefinition?>.IsAny))
            .Returns(new TryGetCallback((TenantDefinition _, Uri r, out ResourceDefinition? def) =>
            {
                def = resourceDefinition;
                return true;
            }));

        var context = CreateContext(resources, scopes);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.NotNull(context.Resources);
        Assert.Single(context.Resources);
        Assert.Equal(Resource1, context.Resources[0].Resource);
    }

    [Fact]
    public async Task ValidateAsync_WithUnknownResource_ShouldReturnError()
    {
        var resources = new[] { UnknownResource };
        var scopes = new[] { Scopes.OpenId };

        _resourceManager
            .Setup(m => m.TryGet(TestTenant.Matched, UnknownResource, out It.Ref<ResourceDefinition?>.IsAny))
            .Returns(new TryGetCallback((TenantDefinition _, Uri r, out ResourceDefinition? def) =>
            {
                def = null;
                return false;
            }));

        var context = CreateContext(resources, scopes);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidTarget, result.Error);
        Assert.Contains("unknown", result.ErrorDescription, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task ValidateAsync_OnValidationFailure_ShouldReturnInvalidTargetError()
    {
        var resources = new[] { UnknownResource };
        var scopes = new[] { Scopes.OpenId };

        _resourceManager
            .Setup(m => m.TryGet(TestTenant.Matched, UnknownResource, out It.Ref<ResourceDefinition?>.IsAny))
            .Returns(new TryGetCallback((TenantDefinition _, Uri r, out ResourceDefinition? def) =>
            {
                def = null;
                return false;
            }));

        var context = CreateContext(resources, scopes);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidTarget, result.Error);
    }

    [Fact]
    public async Task ValidateAsync_OnSuccess_ShouldPopulateResources()
    {
        var resources = new[] { Resource1 };
        var scopes = new[] { Scopes.OpenId, "read" };
        var resourceDefinition = new ResourceDefinition(Resource1, new ScopeDefinition("read"));

        _resourceManager
            .Setup(m => m.TryGet(TestTenant.Matched, Resource1, out It.Ref<ResourceDefinition?>.IsAny))
            .Returns(new TryGetCallback((TenantDefinition _, Uri r, out ResourceDefinition? def) =>
            {
                def = resourceDefinition;
                return true;
            }));

        var context = CreateContext(resources, scopes);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.NotNull(context.Resources);
        Assert.NotEmpty(context.Resources);
    }

    [Fact]
    public async Task ValidateAsync_ShouldCallTryGetForResource()
    {
        var resources = new[] { Resource1 };
        var scopes = new[] { Scopes.OpenId, "read" };
        var resourceDefinition = new ResourceDefinition(Resource1, new ScopeDefinition("read"));

        _resourceManager
            .Setup(m => m.TryGet(TestTenant.Matched, Resource1, out It.Ref<ResourceDefinition?>.IsAny))
            .Returns(new TryGetCallback((TenantDefinition _, Uri r, out ResourceDefinition? def) =>
            {
                def = resourceDefinition;
                return true;
            }));

        var context = CreateContext(resources, scopes);

        await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        _resourceManager.Verify(
            m => m.TryGet(TestTenant.Matched, Resource1, out It.Ref<ResourceDefinition?>.IsAny),
            Times.Once);
    }
}
