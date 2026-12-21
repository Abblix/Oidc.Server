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
using Abblix.Oidc.Server.Features.ScopeManagement;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Moq;
using Xunit;
using Abblix.Oidc.Server.Features.MultiTenancy;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Authorization.Validation;

public class ScopeValidatorTests
{
    private const string ClientId = TestConstants.DefaultClientId;

    private readonly Mock<IScopeManager> _scopeManager;
    private readonly ScopeValidator _validator;

    private readonly ScopeDefinition _openIdScope;
    private readonly ScopeDefinition _profileScope;
    private readonly ScopeDefinition _emailScope;
    private readonly ScopeDefinition _offlineAccessScope;

    public ScopeValidatorTests()
    {
        _scopeManager = new Mock<IScopeManager>();
        _validator = new ScopeValidator(_scopeManager.Object);

        _openIdScope = new ScopeDefinition(Scopes.OpenId);
        _profileScope = new ScopeDefinition(Scopes.Profile, "name", "given_name", "family_name");
        _emailScope = new ScopeDefinition(Scopes.Email, "email", "email_verified");
        _offlineAccessScope = new ScopeDefinition(Scopes.OfflineAccess);

        SetupScopeManager();
    }

    private void SetupScopeManager()
    {
        _scopeManager.Setup(m => m.TryGet(TestTenant.Matched, Scopes.OpenId, out It.Ref<ScopeDefinition?>.IsAny))
            .Returns(new ScopeManagerTryGetCallback((TenantDefinition _, string scope, out ScopeDefinition? definition) =>
            {
                definition = _openIdScope;
                return true;
            }));

        _scopeManager.Setup(m => m.TryGet(TestTenant.Matched, Scopes.Profile, out It.Ref<ScopeDefinition?>.IsAny))
            .Returns(new ScopeManagerTryGetCallback((TenantDefinition _, string scope, out ScopeDefinition? definition) =>
            {
                definition = _profileScope;
                return true;
            }));

        _scopeManager.Setup(m => m.TryGet(TestTenant.Matched, Scopes.Email, out It.Ref<ScopeDefinition?>.IsAny))
            .Returns(new ScopeManagerTryGetCallback((TenantDefinition _, string scope, out ScopeDefinition? definition) =>
            {
                definition = _emailScope;
                return true;
            }));

        _scopeManager.Setup(m => m.TryGet(TestTenant.Matched, Scopes.OfflineAccess, out It.Ref<ScopeDefinition?>.IsAny))
            .Returns(new ScopeManagerTryGetCallback((TenantDefinition _, string scope, out ScopeDefinition? definition) =>
            {
                definition = _offlineAccessScope;
                return true;
            }));
    }

    // Delegate for Moq out parameter support
    private delegate bool ScopeManagerTryGetCallback(TenantDefinition tenant, string scope, out ScopeDefinition? definition);

    private static AuthorizationValidationContext CreateContext(
        string[] scopes,
        FlowTypes flowType = FlowTypes.AuthorizationCode,
        OfflineAccess offlineAccess = OfflineAccess.Disabled,
        ResourceDefinition[]? resources = null,
        string[]? prompt = null,
        string[]? responseType = null)
    {
        var request = new AuthorizationRequest
        {
            ClientId = ClientId,
            ResponseType = responseType ?? [ResponseTypes.Code],
            RedirectUri = new Uri("https://client.example.com/callback"),
            Scope = scopes,
            Prompt = prompt,
        };

        var clientInfo = new ClientInfo(ClientId)
        {
            OfflineAccess = offlineAccess,
            AllowedGrantTypes = [GrantTypes.AuthorizationCode, GrantTypes.RefreshToken],
        };

        return new AuthorizationValidationContext(request)
        {
            Clients = Mock.Of<IClientInfoProvider>(),
            ClientInfo = clientInfo,
            FlowType = flowType,
            ResponseMode = ResponseModes.Query,
            Resources = resources ?? [],
        };
    }

    [Fact]
    public async Task ValidateAsync_WithStandardScopes_ShouldSucceed()
    {
        var context = CreateContext([Scopes.OpenId, Scopes.Profile, Scopes.Email]);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.NotNull(context.Scope);
        Assert.Equal(3, context.Scope.Length);
        Assert.Contains(context.Scope, s => s.Scope == Scopes.OpenId);
        Assert.Contains(context.Scope, s => s.Scope == Scopes.Profile);
        Assert.Contains(context.Scope, s => s.Scope == Scopes.Email);
    }

    // The resource validator asks for the same served scope before the scope validator runs,
    // so it never settles resources for a scope the request is not served with.
    [Theory]
    [InlineData(false, new[] { Scopes.OpenId })]
    [InlineData(true, new[] { Scopes.OpenId, Scopes.OfflineAccess })]
    public void ServedScope_OfADefaultCarryingOfflineAccess_LeavesItOutWhereIgnored(
        bool promptConsent, string[] expected)
    {
        var context = CreateContext(
            [],
            offlineAccess: OfflineAccess.ConsentRequired,
            prompt: promptConsent ? [Prompts.Consent] : null);
        context.ClientInfo.DefaultScope = [Scopes.OpenId, Scopes.OfflineAccess];

        Assert.Equal(expected, context.ServedScope());
    }

    // An ignored offline_access counts as never asked for, so the request carries the client's default on every
    // pass, even with prompt=consent from a client that may not get refresh tokens.
    [Theory]
    [InlineData(false, true, new[] { Scopes.OpenId }, true)]
    [InlineData(true, true, new[] { Scopes.OfflineAccess }, false)]
    [InlineData(true, false, new[] { Scopes.OpenId }, true)]
    public async Task ValidateAsync_OfflineAccessAlone_IsServedAlikeOnEveryPass(
        bool promptConsent, bool mayReceiveRefreshToken, string[] expectedScope, bool expectedNamedNoScope)
    {
        var context = CreateContext(
            [Scopes.OfflineAccess],
            offlineAccess: OfflineAccess.ConsentRequired,
            prompt: promptConsent ? [Prompts.Consent] : null);
        context.ClientInfo.DefaultScope = [Scopes.OpenId];
        if (!mayReceiveRefreshToken)
            context.ClientInfo.AllowedGrantTypes = [GrantTypes.AuthorizationCode];

        Assert.Null(await _validator.ValidateAsync(SingleIssuer.Tenant, context));
        Assert.Equal(expectedScope, context.Request.Scope);
        Assert.Equal(expectedNamedNoScope, context.Request.ClientNamedNoScope);

        var readBack = CreateContext(
            context.Request.Scope,
            offlineAccess: OfflineAccess.ConsentRequired,
            prompt: promptConsent ? [Prompts.Consent] : null);
        readBack.ClientInfo.DefaultScope = [Scopes.OpenId];
        readBack.ClientInfo.AllowedGrantTypes = context.ClientInfo.AllowedGrantTypes;
        readBack.Request = readBack.Request with { ClientNamedNoScope = context.Request.ClientNamedNoScope };

        Assert.Null(await _validator.ValidateAsync(SingleIssuer.Tenant, readBack));
        Assert.Equal(expectedScope, readBack.Request.Scope);
        Assert.Equal(expectedNamedNoScope, readBack.Request.ClientNamedNoScope);
    }

    // OpenID Connect Core 1.0 sections 11 and 17.4: offline_access is received with prompt=consent or by client
    // configuration, else ignored and removed from the request the host's consent provider reads.
    [Theory]
    [InlineData(FlowTypes.AuthorizationCode, ResponseTypes.Code, true, OfflineAccess.ConsentRequired, true)]
    [InlineData(FlowTypes.AuthorizationCode, ResponseTypes.Code, false, OfflineAccess.Allowed, true)]
    [InlineData(FlowTypes.AuthorizationCode, ResponseTypes.Code, false, OfflineAccess.ConsentRequired, false)]
    [InlineData(FlowTypes.Hybrid, $"{ResponseTypes.Code} {ResponseTypes.IdToken}", true, OfflineAccess.ConsentRequired, true)]
    [InlineData(FlowTypes.Hybrid, $"{ResponseTypes.Code} {ResponseTypes.IdToken}", false, OfflineAccess.ConsentRequired, false)]
    [InlineData(FlowTypes.Hybrid, $"{ResponseTypes.Code} {ResponseTypes.Token}", true, OfflineAccess.Allowed, false)]
    [InlineData(FlowTypes.Hybrid, $"{ResponseTypes.Code} {ResponseTypes.IdToken} {ResponseTypes.Token}", true, OfflineAccess.Allowed, false)]
    [InlineData(FlowTypes.None, ResponseTypes.None, true, OfflineAccess.Allowed, false)]
    public async Task ValidateAsync_OfflineAccess_IsReceivedOnlyWithConsentPromptOrClientConditions(
        FlowTypes flowType, string responseType, bool promptConsent, OfflineAccess offlineAccess, bool received)
    {
        var context = CreateContext(
            [Scopes.OpenId, Scopes.OfflineAccess],
            flowType,
            offlineAccess: offlineAccess,
            prompt: promptConsent ? [Prompts.Consent] : null,
            responseType: responseType.Split(' '));

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Equal(received, Array.Exists(context.Scope, scope => scope.Scope == Scopes.OfflineAccess));
        Assert.Equal(received, Array.IndexOf(context.Request.Scope, Scopes.OfflineAccess) >= 0);
        Assert.Contains(context.Scope, scope => scope.Scope == Scopes.OpenId);
    }

    // AllowOfflineAccessWithUserAgentAccessToken lifts only OpenID Connect Core 1.0 section 17.4:
    // a code is still required, and the section 11 consent conditions still hold.
    [Theory]
    [InlineData(FlowTypes.Hybrid, $"{ResponseTypes.Code} {ResponseTypes.Token}", true, true)]
    [InlineData(FlowTypes.Hybrid, $"{ResponseTypes.Code} {ResponseTypes.IdToken} {ResponseTypes.Token}", true, true)]
    [InlineData(FlowTypes.Hybrid, $"{ResponseTypes.Code} {ResponseTypes.Token}", false, false)]
    [InlineData(FlowTypes.Implicit, $"{ResponseTypes.IdToken} {ResponseTypes.Token}", true, false)]
    public async Task ValidateAsync_OfflineAccessBesideAUserAgentAccessToken_IsReceivedOnlyWhereTheHostAllowsIt(
        FlowTypes flowType, string responseType, bool promptConsent, bool received)
    {
        var context = CreateContext(
            [Scopes.OpenId, Scopes.OfflineAccess],
            flowType,
            offlineAccess: OfflineAccess.ConsentRequired,
            prompt: promptConsent ? [Prompts.Consent] : null,
            responseType: responseType.Split(' '));
        context.ClientInfo.AllowOfflineAccessWithUserAgentAccessToken = true;

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Equal(received, Array.Exists(context.Scope, scope => scope.Scope == Scopes.OfflineAccess));
    }

    // OpenID Connect Core 1.0 section 11: without an authorization code offline_access is ignored, not refused.
    [Fact]
    public async Task ValidateAsync_OfflineAccessInImplicitFlow_IsIgnored()
    {
        var context = CreateContext(
            [Scopes.OpenId, Scopes.OfflineAccess],
            FlowTypes.Implicit,
            offlineAccess: OfflineAccess.Allowed,
            prompt: [Prompts.Consent],
            responseType: [ResponseTypes.IdToken, ResponseTypes.Token]);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.DoesNotContain(context.Scope, scope => scope.Scope == Scopes.OfflineAccess);
        Assert.DoesNotContain(Scopes.OfflineAccess, context.Request.Scope);
        Assert.Contains(context.Scope, scope => scope.Scope == Scopes.OpenId);
    }

    // A refresh token comes through the refresh grant or a token exchange. A client with neither has
    // offline_access ignored, so neither the consent nor the code carries it.
    [Theory]
    [InlineData(null, OfflineAccess.ConsentRequired, false)]
    [InlineData(new[] { GrantTypes.AuthorizationCode }, OfflineAccess.ConsentRequired, false)]
    [InlineData(new[] { GrantTypes.AuthorizationCode }, OfflineAccess.Disabled, false)]
    [InlineData(new[] { GrantTypes.AuthorizationCode, GrantTypes.RefreshToken }, OfflineAccess.ConsentRequired, true)]
    [InlineData(new[] { GrantTypes.AuthorizationCode, GrantTypes.TokenExchange }, OfflineAccess.ConsentRequired, true)]
    public async Task ValidateAsync_OfflineAccess_IsReceivedOnlyByAClientThatMayReceiveARefreshToken(
        string[]? allowedGrantTypes, OfflineAccess offlineAccess, bool received)
    {
        var context = CreateContext(
            [Scopes.OpenId, Scopes.OfflineAccess],
            offlineAccess: offlineAccess,
            prompt: [Prompts.Consent]);
        context.ClientInfo.AllowedGrantTypes = allowedGrantTypes;

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Equal(received, Array.Exists(context.Scope, scope => scope.Scope == Scopes.OfflineAccess));
        Assert.Equal(received, Array.IndexOf(context.Request.Scope, Scopes.OfflineAccess) >= 0);
    }

    // Where OpenID Connect Core 1.0 has offline_access ignored, it is ignored for a client not allowed it too.
    [Theory]
    [InlineData(FlowTypes.AuthorizationCode, ResponseTypes.Code, true, true)]
    [InlineData(FlowTypes.AuthorizationCode, ResponseTypes.Code, false, false)]
    [InlineData(FlowTypes.Implicit, $"{ResponseTypes.IdToken} {ResponseTypes.Token}", true, false)]
    [InlineData(FlowTypes.Hybrid, $"{ResponseTypes.Code} {ResponseTypes.Token}", true, false)]
    public async Task ValidateAsync_OfflineAccessWhenClientNotAuthorized_IsRefusedOnlyWhereReceived(
        FlowTypes flowType, string responseType, bool promptConsent, bool refused)
    {
        var context = CreateContext(
            [Scopes.OpenId, Scopes.OfflineAccess],
            flowType,
            offlineAccess: OfflineAccess.Disabled,
            prompt: promptConsent ? [Prompts.Consent] : null,
            responseType: responseType.Split(' '));

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Equal(refused ? ErrorCodes.InvalidScope : null, result?.Error);
        Assert.Equal(refused, Array.IndexOf(context.Request.Scope, Scopes.OfflineAccess) >= 0);
    }

    // Disabled is the default: offline access is the host's explicit grant.
    [Fact]
    public async Task ValidateAsync_OfflineAccessWhenDisabledByDefault_ShouldReturnError()
    {
        var context = CreateContext(
            [Scopes.OpenId, Scopes.OfflineAccess],
            prompt: [Prompts.Consent]);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidScope, result.Error);
    }

    [Fact]
    public async Task ValidateAsync_WithUnknownScope_ShouldReturnError()
    {
        _scopeManager.Setup(m => m.TryGet(TestTenant.Matched, "unknown_scope", out It.Ref<ScopeDefinition?>.IsAny))
            .Returns(new ScopeManagerTryGetCallback((TenantDefinition _, string scope, out ScopeDefinition? definition) =>
            {
                definition = null!;
                return false;
            }));

        var context = CreateContext([Scopes.OpenId, "unknown_scope"]);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidScope, result.Error);
        Assert.Contains("not available", result.ErrorDescription, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task ValidateAsync_WithResourceScope_ShouldSucceed()
    {
        var resourceScopes = new[]
        {
            new ScopeDefinition("resource:read"),
            new ScopeDefinition("resource:write"),
        };

        var resources = new[]
        {
            new ResourceDefinition(new Uri("https://api.example.com"), resourceScopes),
        };

        var context = CreateContext([Scopes.OpenId, "resource:read"], resources: resources);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        // context.Scope holds the manager's scopes only, resource:read belongs to the resource
        Assert.Single(context.Scope);
        Assert.Contains(context.Scope, s => s.Scope == Scopes.OpenId);
    }

    [Fact]
    public async Task ValidateAsync_WithOnlyOpenIdScope_ShouldSucceed()
    {
        var context = CreateContext([Scopes.OpenId]);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Single(context.Scope);
        Assert.Equal(Scopes.OpenId, context.Scope[0].Scope);
    }

    [Fact]
    public async Task ValidateAsync_WithEmptyScopes_ShouldSucceed()
    {
        var context = CreateContext([]);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Empty(context.Scope);
    }

    [Fact]
    public async Task ValidateAsync_OnSuccess_ShouldPopulateContextScope()
    {
        var context = CreateContext([Scopes.OpenId, Scopes.Profile]);
        Assert.Empty(context.Scope);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.NotEmpty(context.Scope);
        Assert.Equal(2, context.Scope.Length);
    }

    [Fact]
    public async Task ValidateAsync_OnFailure_ShouldNotPopulateContextScope()
    {
        var context = CreateContext(
            [Scopes.OpenId, Scopes.OfflineAccess],
            offlineAccess: OfflineAccess.Disabled,
            prompt: [Prompts.Consent]);
        var originalScope = context.Scope;

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Same(originalScope, context.Scope);
    }

    [Fact]
    public async Task ValidateAsync_ErrorResponse_ShouldIncludeRedirectUri()
    {
        var redirectUri = new Uri("https://client.example.com/callback");
        var context = CreateContext(
            [Scopes.OpenId, Scopes.OfflineAccess],
            offlineAccess: OfflineAccess.Disabled,
            prompt: [Prompts.Consent]);
        context.ValidRedirectUri = redirectUri;

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(redirectUri, result.RedirectUri);
    }

    [Fact]
    public async Task ValidateAsync_ErrorResponse_ShouldIncludeResponseMode()
    {
        const string responseMode = ResponseModes.Fragment;
        var context = CreateContext(
            [Scopes.OpenId, Scopes.OfflineAccess],
            offlineAccess: OfflineAccess.Disabled,
            prompt: [Prompts.Consent]);
        context.ResponseMode = responseMode;

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(responseMode, result.ResponseMode);
    }

    [Fact]
    public async Task ValidateAsync_WithMultipleStandardScopes_ShouldSucceed()
    {
        var context = CreateContext([Scopes.OpenId, Scopes.Profile, Scopes.Email, Scopes.Address, Scopes.Phone]);

        _scopeManager.Setup(m => m.TryGet(TestTenant.Matched, Scopes.Address, out It.Ref<ScopeDefinition?>.IsAny))
            .Returns(new ScopeManagerTryGetCallback((TenantDefinition _, string scope, out ScopeDefinition? definition) =>
            {
                definition = new ScopeDefinition(Scopes.Address);
                return true;
            }));

        _scopeManager.Setup(m => m.TryGet(TestTenant.Matched, Scopes.Phone, out It.Ref<ScopeDefinition?>.IsAny))
            .Returns(new ScopeManagerTryGetCallback((TenantDefinition _, string scope, out ScopeDefinition? definition) =>
            {
                definition = new ScopeDefinition(Scopes.Phone);
                return true;
            }));

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Equal(5, context.Scope.Length);
    }

    [Fact]
    public async Task ValidateAsync_ShouldPreserveScopeOrder()
    {
        var context = CreateContext([Scopes.Email, Scopes.Profile, Scopes.OpenId]);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Equal(3, context.Scope.Length);
        Assert.Equal(Scopes.Email, context.Scope[0].Scope);
        Assert.Equal(Scopes.Profile, context.Scope[1].Scope);
        Assert.Equal(Scopes.OpenId, context.Scope[2].Scope);
    }

    [Fact]
    public async Task ValidateAsync_WithDuplicateScopes_ShouldProcessAll()
    {
        var context = CreateContext([Scopes.OpenId, Scopes.Profile, Scopes.OpenId]);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Equal(3, context.Scope.Length);
    }

    [Fact]
    public async Task ValidateAsync_WithOfflineAccessAndUnknownScope_ShouldFailOnOfflineAccess()
    {
        _scopeManager.Setup(m => m.TryGet(TestTenant.Matched, "unknown", out It.Ref<ScopeDefinition?>.IsAny))
            .Returns(new ScopeManagerTryGetCallback((TenantDefinition _, string scope, out ScopeDefinition? definition) =>
            {
                definition = null!;
                return false;
            }));

        var context = CreateContext(
            [Scopes.OpenId, Scopes.OfflineAccess, "unknown"],
            offlineAccess: OfflineAccess.Disabled,
            prompt: [Prompts.Consent]);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidScope, result.Error);
        _scopeManager.Verify(m => m.TryGet(It.IsAny<TenantDefinition>(), "unknown", out It.Ref<ScopeDefinition?>.IsAny), Times.Never);
    }

    [Fact]
    public async Task ValidateAsync_ShouldIncludeScopeClaimTypes()
    {
        var context = CreateContext([Scopes.Profile]);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Single(context.Scope);
        var profileScope = context.Scope[0];
        Assert.Equal(Scopes.Profile, profileScope.Scope);
        Assert.Contains("name", profileScope.ClaimTypes);
        Assert.Contains("given_name", profileScope.ClaimTypes);
        Assert.Contains("family_name", profileScope.ClaimTypes);
    }

    [Fact]
    public async Task ValidateAsync_WithMixedManagerAndResourceScopes_ShouldSucceed()
    {
        var resources = new[]
        {
            new ResourceDefinition(
                new Uri("https://api.example.com"),
                new ScopeDefinition("api:read"),
                new ScopeDefinition("api:write")),
        };

        var context = CreateContext([Scopes.OpenId, "api:read", Scopes.Profile], resources: resources);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        // openid and profile come from the manager, api:read from the resource
        Assert.Equal(2, context.Scope.Length);
        Assert.Contains(context.Scope, s => s.Scope == Scopes.OpenId);
        Assert.Contains(context.Scope, s => s.Scope == Scopes.Profile);
    }

    [Fact]
    public async Task ValidateAsync_WithScopeInNeitherManagerNorResources_ShouldReturnError()
    {
        _scopeManager.Setup(m => m.TryGet(TestTenant.Matched, "custom_scope", out It.Ref<ScopeDefinition?>.IsAny))
            .Returns(new ScopeManagerTryGetCallback((TenantDefinition _, string scope, out ScopeDefinition? definition) =>
            {
                definition = null!;
                return false;
            }));

        var resources = new[]
        {
            new ResourceDefinition(
                new Uri("https://api.example.com"),
                new ScopeDefinition("api:read")),
        };

        var context = CreateContext([Scopes.OpenId, "custom_scope"], resources: resources);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidScope, result.Error);
    }

    // RFC 6749 section 3.3: the default is carried on the request, so the host's consent provider reads the
    // scope the request is served with.
    [Fact]
    public async Task ARequestNamingNoScope_IsServedWithTheClientsDefault()
    {
        var context = CreateContext(scopes: []);
        context.ClientInfo = new ClientInfo(ClientId) { AllowedScopes = [Scopes.Profile], DefaultScope = [Scopes.Profile] };

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Equal([Scopes.Profile], context.Request.Scope);
        Assert.Equal(Scopes.Profile, Assert.Single(context.Scope).Scope);
    }

    [Fact]
    public async Task ARequestNamingNoScope_OfAClientRequiredToNameOne_IsRefused()
    {
        var context = CreateContext(scopes: []);
        context.ClientInfo = new ClientInfo(ClientId) { DefaultScope = [Scopes.Profile], RequireScope = true };

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Equal(ErrorCodes.InvalidScope, result?.Error);
    }

    // OpenID Connect Core 1.0 sections 3.1.2.1 and 3.1.2.2 require a scope with openid in an authentication request,
    // and a default the client never named does not stand in for it.
    [Theory]
    [InlineData(new string[0], new[] { Scopes.OpenId })]
    [InlineData(new string[0], null)]
    [InlineData(new[] { Scopes.Profile }, null)]
    public async Task AnIdTokenRequest_NotNamingOpenId_IsRefusedAsMissingARequiredParameter(
        string[] named, string[]? defaultScope)
    {
        var context = CreateContext(
            named,
            FlowTypes.Hybrid,
            responseType: [ResponseTypes.Code, ResponseTypes.IdToken]);
        context.ClientInfo.DefaultScope = defaultScope;

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Equal(ErrorCodes.InvalidRequest, result?.Error);
    }

    [Fact]
    public async Task AnIdTokenRequest_ReadBackWithAServedDefault_IsRefused()
    {
        var context = CreateContext(
            [Scopes.OpenId],
            FlowTypes.Hybrid,
            responseType: [ResponseTypes.Code, ResponseTypes.IdToken]);
        context.Request = context.Request with { ClientNamedNoScope = true };

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Equal(ErrorCodes.InvalidRequest, result?.Error);
    }

    // The control for AnIdTokenRequest_NotNamingOpenId_IsRefusedAsMissingARequiredParameter.
    [Fact]
    public async Task AnIdTokenRequest_NamingOpenId_IsServed()
    {
        var context = CreateContext(
            [Scopes.OpenId],
            FlowTypes.Hybrid,
            responseType: [ResponseTypes.Code, ResponseTypes.IdToken]);

        Assert.Null(await _validator.ValidateAsync(SingleIssuer.Tenant, context));
    }
}
