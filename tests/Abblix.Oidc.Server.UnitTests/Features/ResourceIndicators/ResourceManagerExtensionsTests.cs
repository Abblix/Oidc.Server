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
using Abblix.Oidc.Server.Features.ResourceIndicators;
using Microsoft.Extensions.Options;
using Moq;
using Xunit;
using Abblix.Oidc.Server.Features.MultiTenancy;

namespace Abblix.Oidc.Server.UnitTests.Features.ResourceIndicators;

public class ResourceManagerExtensionsTests
{
    private readonly IResourceManager _resourceManager;
    private readonly TenantDefinition _tenant;

    public ResourceManagerExtensionsTests()
    {
        var resource1 = new ResourceDefinition(
            new Uri("https://api1.example.com"),
            new ScopeDefinition("api1:read", "read_claim"),
            new ScopeDefinition("api1:write", "write_claim"));

        var resource2 = new ResourceDefinition(
            new Uri("https://api2.example.com"),
            new ScopeDefinition("api2:admin", "admin_claim"));

        var options = Options.Create(new TestIssuer
        {
            Resources = [resource1, resource2]
        });

        _resourceManager = SingleIssuer.ResourceManager();
        _tenant = options.Value.ToTenant();
    }

    [Fact]
    public void Validate_WithValidAbsoluteUri_ShouldSucceed()
    {
        var resources = new[] { new Uri("https://api1.example.com") };
        var scopes = new[] { "api1:read" };

        var result = _resourceManager.Validate(_tenant, resources, scopes, out var definitions, out var error);

        Assert.True(result);
        Assert.Null(error);
        Assert.NotNull(definitions);
        Assert.Single(definitions);
        Assert.Equal(new Uri("https://api1.example.com"), definitions[0].Resource);
    }

    // RFC 8707 section 2: the resource MUST be an absolute URI and MUST NOT include a fragment
    [Fact]
    public void Validate_WithRelativeUri_ShouldFail()
    {
        var resources = new[] { new Uri("/api/resource", UriKind.Relative) };
        var scopes = new[] { "api:read" };

        var result = _resourceManager.Validate(_tenant, resources, scopes, out var definitions, out var error);

        Assert.False(result);
        Assert.Null(definitions);
        Assert.NotNull(error);
        Assert.Equal("The resource must be absolute URI", error);
    }

    [Fact]
    public void Validate_WithFragment_ShouldFail()
    {
        var resources = new[] { new Uri("https://api1.example.com#fragment") };
        var scopes = new[] { "api1:read" };

        var result = _resourceManager.Validate(_tenant, resources, scopes, out var definitions, out var error);

        Assert.False(result);
        Assert.Null(definitions);
        Assert.NotNull(error);
        Assert.Equal("The requested resource must not contain fragment part", error);
    }

    [Theory]
    [InlineData("https://someone@api.example.com", "https://someone@api.example.com", true)]
    [InlineData("https://someone@api.example.com", "https://api.example.com", false)]
    [InlineData("https://api.example.com", "https://someone@api.example.com", false)]
    [InlineData("https://api.example.com", "https://@api.example.com", false)]
    [InlineData("https://api.example.com", "HTTPS://API.example.com:443/", true)]
    public void Validate_ComparesTheResourceWithItsUserInfo(string registered, string requested, bool expected)
    {
        var tenant = new TestIssuer { Resources = [new ResourceDefinition(new Uri(registered))] }.ToTenant();

        var accepted = _resourceManager.Validate(tenant, [new Uri(requested)], [], out _, out _);

        Assert.Equal(expected, accepted);
    }

    // A host's own registry may answer several URIs with one definition
    [Theory]
    [InlineData("https://api.example.com/orders/42", true)]
    [InlineData("https://someone@api.example.com/orders/42", false)]
    public void Validate_TakesTheDefinitionAHostsRegistryAnswersWith(string requested, bool expected)
    {
        var definition = new ResourceDefinition(new Uri("https://api.example.com/orders"));
        var registry = new Mock<IResourceManager>();
        registry.Setup(manager => manager.TryGet(It.IsAny<TenantDefinition>(), It.IsAny<Uri>(), out definition)).Returns(true);

        var accepted = registry.Object.Validate(_tenant, [new Uri(requested)], [], out var definitions, out _);

        Assert.Equal(expected, accepted);
        Assert.Equal(expected ? definition.Resource : null, definitions?.Single().Resource);
    }

    [Fact]
    public void Validate_WithUnknownResource_ShouldFail()
    {
        var resources = new[] { new Uri("https://unknown.example.com") };
        var scopes = new[] { "unknown:read" };

        var result = _resourceManager.Validate(_tenant, resources, scopes, out var definitions, out var error);

        Assert.False(result);
        Assert.Null(definitions);
        Assert.NotNull(error);
        Assert.Equal("The requested resource is unknown", error);
    }

    [Fact]
    public void Validate_WithSingleScope_ShouldFilterScopes()
    {
        var resources = new[] { new Uri("https://api1.example.com") };
        var scopes = new[] { "api1:read" };

        var result = _resourceManager.Validate(_tenant, resources, scopes, out var definitions, out var error);

        Assert.True(result);
        Assert.Null(error);
        Assert.NotNull(definitions);
        var definition = Assert.Single(definitions);
        Assert.Equal(new Uri("https://api1.example.com"), definition.Resource);
        Assert.Single(definition.Scopes);
        Assert.Equal("api1:read", definition.Scopes[0].Scope);
    }

    [Fact]
    public void Validate_WithMultipleScopes_ShouldFilterScopes()
    {
        var resources = new[] { new Uri("https://api1.example.com") };
        var scopes = new[] { "api1:read", "api1:write" };

        var result = _resourceManager.Validate(_tenant, resources, scopes, out var definitions, out var error);

        Assert.True(result);
        Assert.Null(error);
        Assert.NotNull(definitions);
        var definition = Assert.Single(definitions);
        Assert.Equal(new Uri("https://api1.example.com"), definition.Resource);
        Assert.Equal(2, definition.Scopes.Length);
        Assert.Contains(definition.Scopes, s => s.Scope == "api1:read");
        Assert.Contains(definition.Scopes, s => s.Scope == "api1:write");
    }

    [Fact]
    public void Validate_WithMultipleResources_ShouldValidateAll()
    {
        var resources = new[]
        {
            new Uri("https://api1.example.com"),
            new Uri("https://api2.example.com")
        };
        var scopes = new[] { "api1:read", "api2:admin" };

        var result = _resourceManager.Validate(_tenant, resources, scopes, out var definitions, out var error);

        Assert.True(result);
        Assert.Null(error);
        Assert.NotNull(definitions);
        Assert.Equal(2, definitions.Length);

        var def1 = definitions.First(d => d.Resource.AbsoluteUri == "https://api1.example.com/");
        Assert.Single(def1.Scopes);
        Assert.Equal("api1:read", def1.Scopes[0].Scope);

        var def2 = definitions.First(d => d.Resource.AbsoluteUri == "https://api2.example.com/");
        Assert.Single(def2.Scopes);
        Assert.Equal("api2:admin", def2.Scopes[0].Scope);
    }

    [Fact]
    public void Validate_WithEmptyResources_ShouldSucceed()
    {
        var resources = Enumerable.Empty<Uri>();
        var scopes = new[] { "api1:read" };

        var result = _resourceManager.Validate(_tenant, resources, scopes, out var definitions, out var error);

        Assert.True(result);
        Assert.Null(error);
        Assert.NotNull(definitions);
        Assert.Empty(definitions);
    }

    [Fact]
    public void Validate_WithEmptyScopes_ShouldReturnResourceWithNoScopes()
    {
        var resources = new[] { new Uri("https://api1.example.com") };
        var scopes = Enumerable.Empty<string>();

        var result = _resourceManager.Validate(_tenant, resources, scopes, out var definitions, out var error);

        Assert.True(result);
        Assert.Null(error);
        Assert.NotNull(definitions);
        var definition = Assert.Single(definitions);
        Assert.Equal(new Uri("https://api1.example.com"), definition.Resource);
        Assert.Empty(definition.Scopes);
    }

    [Fact]
    public void Validate_WithNonMatchingScopes_ShouldReturnEmptyScopes()
    {
        var resources = new[] { new Uri("https://api1.example.com") };
        var scopes = new[] { "api2:admin" };

        var result = _resourceManager.Validate(_tenant, resources, scopes, out var definitions, out var error);

        Assert.True(result);
        Assert.Null(error);
        Assert.NotNull(definitions);
        var definition = Assert.Single(definitions);
        Assert.Equal(new Uri("https://api1.example.com"), definition.Resource);
        Assert.Empty(definition.Scopes);
    }

    // RFC 8707 section 2: a query component SHOULD NOT be included, but exceptions are allowed
    [Fact]
    public void Validate_WithQueryParameters_ShouldValidate()
    {
        var resourceWithQuery = new ResourceDefinition(
            new Uri("https://api.example.com?version=v1"),
            new ScopeDefinition("api:read"));

        var options = Options.Create(new TestIssuer { Resources = [resourceWithQuery] });
        var manager = SingleIssuer.ResourceManager();
        var tenant = options.Value.ToTenant();

        var resources = new[] { new Uri("https://api.example.com?version=v1") };
        var scopes = new[] { "api:read" };

        var result = manager.Validate(tenant, resources, scopes, out var definitions, out var error);

        Assert.True(result);
        Assert.Null(error);
        Assert.NotNull(definitions);
        var definition = Assert.Single(definitions);
        Assert.Equal("https://api.example.com/?version=v1", definition.Resource.AbsoluteUri);
    }

    [Fact]
    public void Validate_WithFirstResourceInvalid_ShouldFailImmediately()
    {
        var resources = new[]
        {
            new Uri("https://unknown.example.com"),
            new Uri("https://api1.example.com")
        };
        var scopes = new[] { "api1:read" };

        var result = _resourceManager.Validate(_tenant, resources, scopes, out var definitions, out var error);

        Assert.False(result);
        Assert.Null(definitions);
        Assert.NotNull(error);
        Assert.Equal("The requested resource is unknown", error);
    }

    [Fact]
    public void Validate_WithDuplicateResources_ShouldProcessBoth()
    {
        var resources = new[]
        {
            new Uri("https://api1.example.com"),
            new Uri("https://api1.example.com")
        };
        var scopes = new[] { "api1:read" };

        var result = _resourceManager.Validate(_tenant, resources, scopes, out var definitions, out var error);

        Assert.True(result);
        Assert.Null(error);
        Assert.NotNull(definitions);
        Assert.Equal(2, definitions.Length);
        Assert.All(definitions, d => Assert.Equal(new Uri("https://api1.example.com"), d.Resource));
    }

    [Fact]
    public void Validate_ShouldPreserveResourceDefinitionProperties()
    {
        var resources = new[] { new Uri("https://api1.example.com") };
        var scopes = new[] { "api1:read" };

        var result = _resourceManager.Validate(_tenant, resources, scopes, out var definitions, out _);

        Assert.True(result);
        Assert.NotNull(definitions);
        var definition = Assert.Single(definitions);

        Assert.Equal(new Uri("https://api1.example.com"), definition.Resource);
        Assert.Single(definition.Scopes);
        var scope = definition.Scopes[0];
        Assert.Equal("api1:read", scope.Scope);
        Assert.Single(scope.ClaimTypes);
        Assert.Equal("read_claim", scope.ClaimTypes[0]);
    }

    [Fact]
    public void Validate_WithPort_ShouldValidate()
    {
        var resourceWithPort = new ResourceDefinition(
            new Uri("https://api.example.com:8443"),
            new ScopeDefinition("api:read"));

        var options = Options.Create(new TestIssuer { Resources = [resourceWithPort] });
        var manager = SingleIssuer.ResourceManager();
        var tenant = options.Value.ToTenant();

        var resources = new[] { new Uri("https://api.example.com:8443") };
        var scopes = new[] { "api:read" };

        var result = manager.Validate(tenant, resources, scopes, out var definitions, out var error);

        Assert.True(result);
        Assert.Null(error);
        Assert.NotNull(definitions);
        var definition = Assert.Single(definitions);
        Assert.Equal("https://api.example.com:8443/", definition.Resource.AbsoluteUri);
    }
}
