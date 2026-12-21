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
using Abblix.Oidc.Server.Features.ResourceIndicators;
using Abblix.Oidc.Server.Model;
using Moq;
using Xunit;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Abblix.Oidc.Server.Features.MultiTenancy;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.BackChannelAuthentication.Validation;

public class ResourceValidatorTests
{
    private readonly Mock<IResourceManager> _resourceManager;
    private readonly ResourceValidator _validator;

    public ResourceValidatorTests()
    {
        _resourceManager = new Mock<IResourceManager>(MockBehavior.Strict);
        _validator = new ResourceValidator(_resourceManager.Object);
    }

    private BackChannelAuthenticationValidationContext CreateContext(Uri[]? resources = null, string[]? scopes = null)
    {
        var request = new BackChannelAuthenticationRequest
        {
            Scope = scopes ?? [TestConstants.DefaultScope],
            Resources = resources
        };

        var clientRequest = new ClientRequest { ClientId = "test-client" };

        return new BackChannelAuthenticationValidationContext(request, clientRequest)
        {
            ClientInfo = new ClientInfo("test-client")
        };
    }

    [Fact]
    public async Task ARequestNamingNoScope_KeepsTheResourceScopesOfTheClientsDefault()
    {
        var resource = new Uri("https://orders.example.com");
        var tenant = new TestIssuer { Resources = [new ResourceDefinition(resource, new ScopeDefinition("orders.read"))] }
            .ToTenant();
        var context = CreateContext(resources: [resource], scopes: []);
        context.ClientInfo = new ClientInfo("test-client") { AllowedScopes = ["orders.read"], DefaultScope = ["orders.read"] };

        var result = await new ResourceValidator(SingleIssuer.ResourceManager()).ValidateAsync(tenant, context);

        Assert.Null(result);
        Assert.Equal("orders.read", Assert.Single(Assert.Single(context.Resources).Scopes).Scope);
    }

    // An ignored offline_access is dropped before the resources are settled, so a resource cannot keep it.
    [Fact]
    public async Task AnIgnoredOfflineAccess_IsNotKeptOnAResourceDeclaringIt()
    {
        var resource = new Uri("https://orders.example.com");
        var tenant = new TestIssuer
        {
            Resources =
            [
                new ResourceDefinition(
                    resource, new ScopeDefinition("orders.read"), new ScopeDefinition(Scopes.OfflineAccess)),
            ],
        }.ToTenant();
        var context = CreateContext(resources: [resource], scopes: ["orders.read", Scopes.OfflineAccess]);
        context.ClientInfo = new ClientInfo("test-client")
        {
            AllowedScopes = ["orders.read", Scopes.OfflineAccess],
            AllowedGrantTypes = [GrantTypes.Ciba],
        };

        var result = await new ResourceValidator(SingleIssuer.ResourceManager()).ValidateAsync(tenant, context);

        Assert.Null(result);
        Assert.Equal("orders.read", Assert.Single(Assert.Single(context.Resources).Scopes).Scope);
    }

    [Fact]
    public async Task ValidateAsync_WithNoResources_ShouldReturnNull()
    {
        var context = CreateContext(resources: null);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithEmptyResourcesArray_ShouldReturnNull()
    {
        var context = CreateContext(resources: []);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithValidResource_ShouldReturnNull()
    {
        var resourceUri = new Uri("https://api.example.com");
        var resourceDefinition = new ResourceDefinition(
            resourceUri,
            new ScopeDefinition(TestConstants.DefaultScope, Array.Empty<string>()));

        _resourceManager
            .Setup(rm => rm.TryGet(TestTenant.Matched, resourceUri, out It.Ref<ResourceDefinition?>.IsAny))
            .Returns(new TryGetCallback((TenantDefinition _, Uri uri, out ResourceDefinition? def) =>
            {
                def = resourceDefinition;
                return true;
            }));

        var context = CreateContext(resources: [resourceUri]);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.NotNull(context.Resources);
        Assert.Single(context.Resources);
        Assert.Equal(resourceUri, context.Resources[0].Resource);
    }

    private delegate bool TryGetCallback(TenantDefinition tenant, Uri uri, out ResourceDefinition? definition);

    [Fact]
    public async Task ValidateAsync_WithRelativeUri_ShouldReturnInvalidTarget()
    {
        var relativeUri = new Uri("/api/resource", UriKind.Relative);
        var context = CreateContext(resources: [relativeUri]);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidTarget, result.Error);
        Assert.Equal("The resource must be absolute URI", result.ErrorDescription);
    }

    [Fact]
    public async Task ValidateAsync_WithFragment_ShouldReturnInvalidTarget()
    {
        var uriWithFragment = new Uri("https://api.example.com#fragment");
        var context = CreateContext(resources: [uriWithFragment]);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidTarget, result.Error);
        Assert.Equal("The requested resource must not contain fragment part", result.ErrorDescription);
    }

    [Fact]
    public async Task ValidateAsync_WithUnknownResource_ShouldReturnInvalidTarget()
    {
        var unknownResource = new Uri("https://unknown.example.com");

        _resourceManager
            .Setup(rm => rm.TryGet(TestTenant.Matched, unknownResource, out It.Ref<ResourceDefinition?>.IsAny))
            .Returns(new TryGetCallback((TenantDefinition _, Uri uri, out ResourceDefinition? def) =>
            {
                def = null;
                return false;
            }));

        var context = CreateContext(resources: [unknownResource]);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidTarget, result.Error);
        Assert.Equal("The requested resource is unknown", result.ErrorDescription);
    }

    [Fact]
    public async Task ValidateAsync_WithMultipleValidResources_ShouldReturnNull()
    {
        var resource1 = new Uri("https://api1.example.com");
        var resource2 = new Uri("https://api2.example.com");

        var definition1 = new ResourceDefinition(resource1, new ScopeDefinition(TestConstants.DefaultScope, Array.Empty<string>()));
        var definition2 = new ResourceDefinition(resource2, new ScopeDefinition(TestConstants.DefaultScope, Array.Empty<string>()));

        _resourceManager
            .Setup(rm => rm.TryGet(TestTenant.Matched, resource1, out It.Ref<ResourceDefinition?>.IsAny))
            .Returns(new TryGetCallback((TenantDefinition _, Uri uri, out ResourceDefinition? def) =>
            {
                def = definition1;
                return true;
            }));

        _resourceManager
            .Setup(rm => rm.TryGet(TestTenant.Matched, resource2, out It.Ref<ResourceDefinition?>.IsAny))
            .Returns(new TryGetCallback((TenantDefinition _, Uri uri, out ResourceDefinition? def) =>
            {
                def = definition2;
                return true;
            }));

        var context = CreateContext(resources: [resource1, resource2]);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.NotNull(context.Resources);
        Assert.Equal(2, context.Resources.Length);
    }

    [Fact]
    public async Task ValidateAsync_WithScopeFiltering_ShouldFilterScopes()
    {
        var resourceUri = new Uri("https://api.example.com");
        var resourceDefinition = new ResourceDefinition(
            resourceUri,
            new ScopeDefinition(TestConstants.DefaultScope, Array.Empty<string>()),
            new ScopeDefinition(Scopes.Profile, Array.Empty<string>()),
            new ScopeDefinition(Scopes.Email, Array.Empty<string>()));

        _resourceManager
            .Setup(rm => rm.TryGet(TestTenant.Matched, resourceUri, out It.Ref<ResourceDefinition?>.IsAny))
            .Returns(new TryGetCallback((TenantDefinition _, Uri uri, out ResourceDefinition? def) =>
            {
                def = resourceDefinition;
                return true;
            }));

        var context = CreateContext(
            resources: [resourceUri],
            scopes: [TestConstants.DefaultScope, Scopes.Profile]);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.NotNull(context.Resources);
        Assert.Single(context.Resources);
        Assert.Equal(2, context.Resources[0].Scopes.Length);
    }

    [Fact]
    public async Task ValidateAsync_OnSuccess_ShouldSetResourcesOnContext()
    {
        var resourceUri = new Uri("https://api.example.com");
        var resourceDefinition = new ResourceDefinition(resourceUri, new ScopeDefinition(TestConstants.DefaultScope, Array.Empty<string>()));

        _resourceManager
            .Setup(rm => rm.TryGet(TestTenant.Matched, resourceUri, out It.Ref<ResourceDefinition?>.IsAny))
            .Returns(new TryGetCallback((TenantDefinition _, Uri uri, out ResourceDefinition? def) =>
            {
                def = resourceDefinition;
                return true;
            }));

        var context = CreateContext(resources: [resourceUri]);

        await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(context.Resources);
        Assert.Single(context.Resources);
    }

    [Fact]
    public async Task ValidateAsync_WithMixedResources_ShouldFailAtFirstInvalid()
    {
        var invalidResource = new Uri("/relative", UriKind.Relative);
        var validResource = new Uri("https://api1.example.com");

        var context = CreateContext(resources: [invalidResource, validResource]);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidTarget, result.Error);
    }
}
