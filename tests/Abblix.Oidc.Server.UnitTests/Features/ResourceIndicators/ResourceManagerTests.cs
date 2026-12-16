// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ResourceIndicators;
using Microsoft.Extensions.Options;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.ResourceIndicators;

public class ResourceManagerTests
{
    [Fact]
    public void Constructor_WithNoResources_ShouldCreateEmptyManager()
    {
        var options = Options.Create(new TestIssuer());

        var manager = SingleIssuer.ResourceManager();
        var tenant = options.Value.ToTenant();

        var testUri = new Uri("https://api.example.com");
        Assert.False(manager.TryGet(tenant, testUri, out var definition));
        Assert.Null(definition);
    }

    [Fact]
    public void Constructor_WithSingleResource_ShouldRegisterResource()
    {
        var resourceUri = new Uri("https://api.example.com");
        var resource = new ResourceDefinition(resourceUri,
            new ScopeDefinition("read", "read_claim"),
            new ScopeDefinition("write", "write_claim"));

        var options = Options.Create(new TestIssuer
        {
            Resources = [resource]
        });

        var manager = SingleIssuer.ResourceManager();
        var tenant = options.Value.ToTenant();

        Assert.True(manager.TryGet(tenant, resourceUri, out var retrieved));
        Assert.NotNull(retrieved);
        Assert.Equal(resourceUri, retrieved.Resource);
        Assert.Equal(2, retrieved.Scopes.Length);
    }

    [Fact]
    public void Constructor_WithMultipleResources_ShouldRegisterAll()
    {
        var resource1 = new ResourceDefinition(
            new Uri("https://api1.example.com"),
            new ScopeDefinition("api1:read"));

        var resource2 = new ResourceDefinition(
            new Uri("https://api2.example.com"),
            new ScopeDefinition("api2:write"));

        var resource3 = new ResourceDefinition(
            new Uri("https://api3.example.com"),
            new ScopeDefinition("api3:admin"));

        var options = Options.Create(new TestIssuer
        {
            Resources = [resource1, resource2, resource3]
        });

        var manager = SingleIssuer.ResourceManager();
        var tenant = options.Value.ToTenant();

        Assert.True(manager.TryGet(tenant, new Uri("https://api1.example.com"), out _));
        Assert.True(manager.TryGet(tenant, new Uri("https://api2.example.com"), out _));
        Assert.True(manager.TryGet(tenant, new Uri("https://api3.example.com"), out _));
    }

    [Fact]
    public void TryGet_WithUnregisteredResource_ShouldReturnFalse()
    {
        var registeredUri = new Uri("https://api.example.com");
        var unregisteredUri = new Uri("https://unknown.example.com");

        var resource = new ResourceDefinition(registeredUri,
            new ScopeDefinition("read"));

        var options = Options.Create(new TestIssuer { Resources = [resource] });
        var manager = SingleIssuer.ResourceManager();
        var tenant = options.Value.ToTenant();

        var result = manager.TryGet(tenant, unregisteredUri, out var definition);

        Assert.False(result);
        Assert.Null(definition);
    }

    [Fact]
    public void TryGet_WithDifferentCase_ShouldRespectUriEquality()
    {
        var resourceUri = new Uri("https://api.example.com/v1");
        var resource = new ResourceDefinition(resourceUri, new ScopeDefinition("read"));

        var options = Options.Create(new TestIssuer { Resources = [resource] });
        var manager = SingleIssuer.ResourceManager();
        var tenant = options.Value.ToTenant();

        // Scheme and host are case-insensitive
        Assert.True(manager.TryGet(tenant, new Uri("HTTPS://API.EXAMPLE.COM/v1"), out _));

        // Path is case-sensitive
        Assert.False(manager.TryGet(tenant, new Uri("https://api.example.com/V1"), out _));
    }

    [Fact]
    public void TryGet_ShouldPreserveAllScopes()
    {
        var resourceUri = new Uri("https://api.example.com");
        var resource = new ResourceDefinition(resourceUri,
            new ScopeDefinition("read", "read_claim"),
            new ScopeDefinition("write", "write_claim"),
            new ScopeDefinition("delete", "delete_claim"));

        var options = Options.Create(new TestIssuer { Resources = [resource] });
        var manager = SingleIssuer.ResourceManager();
        var tenant = options.Value.ToTenant();

        var result = manager.TryGet(tenant, resourceUri, out var definition);

        Assert.True(result);
        Assert.NotNull(definition);
        Assert.Equal(3, definition.Scopes.Length);
        Assert.Contains(definition.Scopes, s => s.Scope == "read");
        Assert.Contains(definition.Scopes, s => s.Scope == "write");
        Assert.Contains(definition.Scopes, s => s.Scope == "delete");
    }

    [Fact]
    public void TryGet_WithQueryParameters_ShouldMatchExactly()
    {
        var resourceWithQuery = new Uri("https://api.example.com?version=v1");
        var resourceWithoutQuery = new Uri("https://api.example.com");

        var resource = new ResourceDefinition(resourceWithQuery, new ScopeDefinition("read"));

        var options = Options.Create(new TestIssuer { Resources = [resource] });
        var manager = SingleIssuer.ResourceManager();
        var tenant = options.Value.ToTenant();

        Assert.True(manager.TryGet(tenant, resourceWithQuery, out _));
        Assert.False(manager.TryGet(tenant, resourceWithoutQuery, out _));
    }

    [Fact]
    public void TryGet_WithPort_ShouldMatchExactly()
    {
        var resourceWithPort = new Uri("https://api.example.com:8443");
        var resourceDefaultPort = new Uri("https://api.example.com");

        var resource = new ResourceDefinition(resourceWithPort, new ScopeDefinition("read"));

        var options = Options.Create(new TestIssuer { Resources = [resource] });
        var manager = SingleIssuer.ResourceManager();
        var tenant = options.Value.ToTenant();

        Assert.True(manager.TryGet(tenant, resourceWithPort, out _));
        Assert.False(manager.TryGet(tenant, resourceDefaultPort, out _));
    }

    [Fact]
    public void Constructor_WithNullResources_ShouldCreateEmptyManager()
    {
        var options = Options.Create(new TestIssuer { Resources = null });

        var manager = SingleIssuer.ResourceManager();
        var tenant = options.Value.ToTenant();

        Assert.False(manager.TryGet(tenant, new Uri("https://api.example.com"), out _));
    }

    [Fact]
    public void Constructor_WithEmptyResourcesArray_ShouldCreateEmptyManager()
    {
        var options = Options.Create(new TestIssuer { Resources = [] });

        var manager = SingleIssuer.ResourceManager();
        var tenant = options.Value.ToTenant();

        Assert.False(manager.TryGet(tenant, new Uri("https://api.example.com"), out _));
    }

    // A domain-only URI normalizes its trailing slash, so the difference shows only on a path
    [Fact]
    public void TryGet_WithTrailingSlash_ShouldMatchExactly()
    {
        var resourceWithSlash = new Uri("https://api.example.com/v1/");
        var resourceWithoutSlash = new Uri("https://api.example.com/v1");

        var resource = new ResourceDefinition(resourceWithSlash, new ScopeDefinition("read"));

        var options = Options.Create(new TestIssuer { Resources = [resource] });
        var manager = SingleIssuer.ResourceManager();
        var tenant = options.Value.ToTenant();

        Assert.True(manager.TryGet(tenant, resourceWithSlash, out _));
        Assert.False(manager.TryGet(tenant, resourceWithoutSlash, out _));
    }

    [Fact]
    public void TryGet_WithPath_ShouldMatchExactly()
    {
        var resource1 = new ResourceDefinition(
            new Uri("https://api.example.com/v1"),
            new ScopeDefinition("read"));

        var resource2 = new ResourceDefinition(
            new Uri("https://api.example.com/v2"),
            new ScopeDefinition("read"));

        var options = Options.Create(new TestIssuer { Resources = [resource1, resource2] });
        var manager = SingleIssuer.ResourceManager();
        var tenant = options.Value.ToTenant();

        Assert.True(manager.TryGet(tenant, new Uri("https://api.example.com/v1"), out var def1));
        Assert.True(manager.TryGet(tenant, new Uri("https://api.example.com/v2"), out var def2));
        Assert.NotSame(def1, def2);
    }

    [Fact]
    public void TryGet_ShouldPreserveResourceDefinitionProperties()
    {
        var resourceUri = new Uri("https://api.example.com");
        var scopes = new[]
        {
            new ScopeDefinition("read", "read_claim1", "read_claim2"),
            new ScopeDefinition("write", "write_claim1")
        };

        var resource = new ResourceDefinition(resourceUri, scopes);

        var options = Options.Create(new TestIssuer { Resources = [resource] });
        var manager = SingleIssuer.ResourceManager();
        var tenant = options.Value.ToTenant();

        var result = manager.TryGet(tenant, resourceUri, out var definition);

        Assert.True(result);
        Assert.NotNull(definition);
        Assert.Equal(resourceUri, definition.Resource);

        var readScope = definition.Scopes[0];
        Assert.Equal("read", readScope.Scope);
        Assert.Equal(2, readScope.ClaimTypes.Length);
        Assert.Contains("read_claim1", readScope.ClaimTypes);
        Assert.Contains("read_claim2", readScope.ClaimTypes);

        var writeScope = definition.Scopes[1];
        Assert.Equal("write", writeScope.Scope);
        Assert.Single(writeScope.ClaimTypes);
        Assert.Contains("write_claim1", writeScope.ClaimTypes);
    }

    // RFC 8707 section 2: refused rather than kept as an entry no request could ever match
    [Fact]
    public void FirstLookup_WithNonAbsoluteResourceUri_Throws()
    {
        var resource = new ResourceDefinition(new Uri("/relative/api", UriKind.Relative), new ScopeDefinition("read"));
        var options = Options.Create(new TestIssuer { Resources = [resource] });

        Assert.Throws<ArgumentException>(
            () => SingleIssuer.ResourceManager().TryGet(options.Value.ToTenant(), new Uri("https://api.example.com"), out _));
    }

    [Fact]
    public void FirstLookup_WithDuplicateResourceUris_Throws()
    {
        var uri = new Uri("https://api.example.com");
        var options = Options.Create(new TestIssuer
        {
            Resources =
            [
                new ResourceDefinition(uri, new ScopeDefinition("read")),
                new ResourceDefinition(uri, new ScopeDefinition("write")),
            ],
        });

        Assert.Throws<ArgumentException>(
            () => SingleIssuer.ResourceManager().TryGet(options.Value.ToTenant(), new Uri("https://api.example.com"), out _));
    }
}
