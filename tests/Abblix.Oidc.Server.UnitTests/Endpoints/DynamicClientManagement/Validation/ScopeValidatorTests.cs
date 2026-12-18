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
using Abblix.Oidc.Server.Endpoints.DynamicClientManagement.Validation;
using Abblix.Oidc.Server.Features.ScopeManagement;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Moq;
using Xunit;
using Abblix.Oidc.Server.Features.MultiTenancy;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.DynamicClientManagement.Validation;

// RFC 7591 section 2 defines the scope client metadata
public class ScopeValidatorTests
{
    private readonly Mock<IScopeManager> _scopeManager = new();
    private readonly ScopeValidator _validator;

    public ScopeValidatorTests()
    {
        _validator = new ScopeValidator(_scopeManager.Object);
    }

    private static ClientRegistrationValidationContext CreateContext(string[]? scope)
    {
        var request = new ClientRegistrationRequest
        {
            RedirectUris = [TestConstants.DefaultRedirectUri],
            Scope = scope,
        };
        return new ClientRegistrationValidationContext(request);
    }

    [Fact]
    public async Task ValidateAsync_WithNullScope_ShouldReturnNull()
    {
        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, CreateContext(null));
        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithEmptyScope_IsRefusedAsInvalidClientMetadata()
    {
        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, CreateContext([]));
        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
    }

    [Fact]
    public async Task ValidateAsync_WithKnownScopes_ShouldReturnNull()
    {
        ScopeDefinition? def = new(Scopes.OpenId);
        _scopeManager
            .Setup(m => m.TryGet(TestTenant.Matched, Scopes.OpenId, out def))
            .Returns(true);

        ScopeDefinition? def2 = new(Scopes.Profile);
        _scopeManager
            .Setup(m => m.TryGet(TestTenant.Matched, Scopes.Profile, out def2))
            .Returns(true);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, CreateContext([Scopes.OpenId, Scopes.Profile]));
        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithUnknownScope_ShouldReturnError()
    {
        ScopeDefinition? def = new(Scopes.OpenId);
        _scopeManager
            .Setup(m => m.TryGet(TestTenant.Matched, Scopes.OpenId, out def))
            .Returns(true);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, CreateContext([Scopes.OpenId, "unknown_scope"]));

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
        Assert.Contains("unknown_scope", result.ErrorDescription);
    }

    private const string ResourceScope = "orders.read";

    private static TenantDefinition TenantWithResourceScope => new TestIssuer
    {
        Resources = [new ResourceDefinition(new Uri("https://api.example.com/orders"), new ScopeDefinition(ResourceScope))],
    }.ToTenant();

    // An authorization request naming a resource is served that resource's scopes, so registering for one is fine
    [Fact]
    public async Task AScopeOnlyAResourceDeclares_IsAccepted()
    {
        var validator = new ScopeValidator(SingleIssuer.ScopeManager());

        var result = await validator.ValidateAsync(TenantWithResourceScope, CreateContext([Scopes.OpenId, ResourceScope]));

        Assert.Null(result);
    }

    [Fact]
    public async Task AScopeNoResourceDeclares_IsInvalidClientMetadata()
    {
        var validator = new ScopeValidator(SingleIssuer.ScopeManager());

        var result = await validator.ValidateAsync(TenantWithResourceScope, CreateContext([ResourceScope, "unknown_scope"]));

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
    }
}
