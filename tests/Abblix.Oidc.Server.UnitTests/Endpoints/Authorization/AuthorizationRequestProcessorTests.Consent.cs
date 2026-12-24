// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Text.Json.Nodes;
using System;
using System.Linq;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Authorization.Interfaces;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.Consents;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Authorization;

public partial class AuthorizationRequestProcessorTests
{
    [Fact]
    public async Task ProcessAsync_WithPendingConsentAndPromptNone_ShouldReturnConsentRequired()
    {
        var request = CreateRequest(prompt: [Prompts.None]);
        var session = CreateAuthSession();
        var consents = CreateConsents(pendingScopes: [new ScopeDefinition(Scopes.Email)]);

        _authSessionService
            .Setup(s => s.GetAvailableAuthSessions())
            .Returns(new[] { session }.ToAsyncEnumerable());

        _consentsProvider
            .Setup(p => p.GetUserConsentsAsync(TestTenant.Matched, request, session))
            .ReturnsAsync(consents);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        var error = Assert.IsType<AuthorizationError>(result);
        Assert.Equal(ErrorCodes.ConsentRequired, error.Error);
    }

    [Theory]
    [InlineData(-60)]
    [InlineData(null)]
    public async Task ProcessAsync_PromptConsentNotGivenOnItsPage_AsksForEveryScope(int? givenSecondsBeforeNow)
    {
        var request = CreateRequest(prompt: [Prompts.Consent], scope: [Scopes.OpenId, Scopes.Email]);
        var session = CreateAuthSession();
        var granted = CreateConsents(grantedScopes: [.. request.Scope]) with
        {
            GivenAt = givenSecondsBeforeNow is { } seconds ? _timeProvider.GetUtcNow().AddSeconds(seconds) : null,
        };
        _authSessionService
            .Setup(s => s.GetAvailableAuthSessions())
            .Returns(new[] { session }.ToAsyncEnumerable());
        _consentsProvider
            .Setup(p => p.GetUserConsentsAsync(TestTenant.Matched, request, session))
            .ReturnsAsync(granted);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        var consentRequired = Assert.IsType<ConsentRequired>(result);
        Assert.Equal(request.Scope, consentRequired.RequiredUserConsents.Scopes);
        Assert.Equal(_timeProvider.GetUtcNow(), consentRequired.Model.Prompted![Prompts.Consent]);
    }

    [Fact]
    public async Task ProcessAsync_PromptConsentGivenWithoutTheEndUser_NeedsNoConsentPage()
    {
        var request = CreateRequest(prompt: [Prompts.Consent], scope: [Scopes.OpenId, Scopes.Email]);
        var session = CreateAuthSession();
        var granted = await new NullConsentService().GetUserConsentsAsync(SingleIssuer.Tenant, request, session);
        _authSessionService
            .Setup(s => s.GetAvailableAuthSessions())
            .Returns(new[] { session }.ToAsyncEnumerable());
        _consentsProvider
            .Setup(p => p.GetUserConsentsAsync(TestTenant.Matched, request, session))
            .ReturnsAsync(granted);
        _authorizationCodeService
            .Setup(s => s.GenerateAuthorizationCodeAsync(TestTenant.Matched, It.IsAny<AuthorizedGrant>(), It.IsAny<TimeSpan>()))
            .ReturnsAsync("code");

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.Equal(request.Model.Scope, Assert.IsType<SuccessfullyAuthenticated>(result).GrantedScopes);
    }

    [Fact]
    public async Task ProcessAsync_PromptConsentAlreadyOnItsPage_IsAnsweredByConsentGivenWithoutTheEndUser()
    {
        var request = CreateRequest(
            prompt: [Prompts.Consent],
            scope: [Scopes.OpenId, Scopes.Email],
            promptedAt: _timeProvider.GetUtcNow().AddSeconds(-30));
        var session = CreateAuthSession();
        var granted = CreateConsents(grantedScopes: [.. request.Scope]) with { GivenWithoutEndUser = true };
        _authSessionService
            .Setup(s => s.GetAvailableAuthSessions())
            .Returns(new[] { session }.ToAsyncEnumerable());
        _consentsProvider
            .Setup(p => p.GetUserConsentsAsync(TestTenant.Matched, request, session))
            .ReturnsAsync(granted);
        _authorizationCodeService
            .Setup(s => s.GenerateAuthorizationCodeAsync(TestTenant.Matched, It.IsAny<AuthorizedGrant>(), It.IsAny<TimeSpan>()))
            .ReturnsAsync("code");

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.Equal(request.Model.Scope, Assert.IsType<SuccessfullyAuthenticated>(result).GrantedScopes);
    }

    [Fact]
    public async Task ProcessAsync_PromptConsentGivenOnItsPage_TakesTheHostsConsents()
    {
        var shownAt = _timeProvider.GetUtcNow();
        _timeProvider.Advance(TimeSpan.FromSeconds(10));
        var request = CreateRequest(prompt: [Prompts.Consent], scope: [Scopes.OpenId, Scopes.Email], promptedAt: shownAt);
        var session = CreateAuthSession();
        var stillPending = new[] { new ScopeDefinition(Scopes.Email) };
        var consents = CreateConsents(pendingScopes: stillPending) with { GivenAt = shownAt.AddSeconds(5) };
        _authSessionService
            .Setup(s => s.GetAvailableAuthSessions())
            .Returns(new[] { session }.ToAsyncEnumerable());
        _consentsProvider
            .Setup(p => p.GetUserConsentsAsync(TestTenant.Matched, request, session))
            .ReturnsAsync(consents);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        var consentRequired = Assert.IsType<ConsentRequired>(result);
        Assert.Equal(stillPending, consentRequired.RequiredUserConsents.Scopes);
    }

    private static readonly Uri RefusalResource = new("https://api.example.com");

    private async Task<string?> ErrorOfAsync(ValidAuthorizationRequest request, UserConsents consents)
    {
        var session = CreateAuthSession();
        _authSessionService
            .Setup(s => s.GetAvailableAuthSessions())
            .Returns(new[] { session }.ToAsyncEnumerable());
        _consentsProvider
            .Setup(p => p.GetUserConsentsAsync(TestTenant.Matched, request, session))
            .ReturnsAsync(consents);
        _authorizationCodeService
            .Setup(s => s.GenerateAuthorizationCodeAsync(TestTenant.Matched, It.IsAny<AuthorizedGrant>(), It.IsAny<TimeSpan>()))
            .ReturnsAsync("code");

        return (await _processor.ProcessAsync(SingleIssuer.Tenant, request) as AuthorizationError)?.Error;
    }

    private UserConsents Given(ConsentDefinition granted) => new()
    {
        Granted = granted,
        GivenAt = _timeProvider.GetUtcNow(),
    };

    [Fact]
    public async Task ProcessAsync_ConsentGivenGrantingNoScopeAsked_IsARefusal()
        => Assert.Equal(ErrorCodes.AccessDenied, await ErrorOfAsync(CreateRequest(), Given(new ConsentDefinition([], []))));

    [Fact]
    public async Task ProcessAsync_EmptyConsentNotGiven_IsNoRefusal()
        => Assert.Null(await ErrorOfAsync(CreateRequest(), new UserConsents { Granted = new ConsentDefinition([], []) }));

    [Fact]
    public async Task ProcessAsync_ConsentGivenGrantingNoResourceAsked_IsARefusal()
    {
        var request = CreateRequest(scope: [], resources: [new ResourceDefinition(RefusalResource)]);

        Assert.Equal(ErrorCodes.AccessDenied, await ErrorOfAsync(request, Given(new ConsentDefinition([], []))));
    }

    [Fact]
    public async Task ProcessAsync_ConsentGivenGrantingAResourceAsked_IsNoRefusal()
    {
        var resource = new ResourceDefinition(RefusalResource);
        var request = CreateRequest(scope: [], resources: [resource]);

        Assert.Null(await ErrorOfAsync(request, Given(new ConsentDefinition([], [resource]))));
    }

    [Fact]
    public async Task ProcessAsync_RequestAskingForNothing_IsNoRefusal()
        => Assert.Null(await ErrorOfAsync(CreateRequest(scope: []), Given(new ConsentDefinition([], []))));

    // A given consent leaving the details list out must not pass the requested details through.
    [Fact]
    public async Task ProcessAsync_DetailsAskedAndGivenConsentWithoutAList_IsARefusal()
    {
        var request = CreateRequest(scope: [], authorizationDetails: [new JsonObject { ["type"] = "payment_initiation" }]);

        Assert.Equal(ErrorCodes.AccessDenied, await ErrorOfAsync(request, Given(new ConsentDefinition([], []))));
    }

    [Fact]
    public async Task ProcessAsync_ScopeAndDetailsAskedAndNothingGranted_IsARefusal()
    {
        var request = CreateRequest(authorizationDetails: [new JsonObject { ["type"] = "payment_initiation" }]);

        Assert.Equal(ErrorCodes.AccessDenied, await ErrorOfAsync(request, Given(new ConsentDefinition([], []))));
    }

    [Fact]
    public async Task ProcessAsync_ScopeAskedAndOnlyUnaskedDetailsGranted_IsARefusal()
    {
        var consents = Given(new ConsentDefinition([], [])
        {
            AuthorizationDetails = [new JsonObject { ["type"] = "payment_initiation" }],
        });

        Assert.Equal(ErrorCodes.AccessDenied, await ErrorOfAsync(CreateRequest(), consents));
    }

    [Fact]
    public async Task ProcessAsync_DetailsAskedAndAllRefused_IsARefusal()
    {
        var request = CreateRequest(scope: [], authorizationDetails: [new JsonObject { ["type"] = "payment_initiation" }]);
        var consents = Given(new ConsentDefinition([], []) { AuthorizationDetails = [] });

        Assert.Equal(ErrorCodes.AccessDenied, await ErrorOfAsync(request, consents));
    }

    [Fact]
    public async Task ProcessAsync_WithPendingScopes_ShouldReturnConsentRequired()
    {
        var request = CreateRequest();
        var session = CreateAuthSession();
        var pendingScopes = new[] { new ScopeDefinition(Scopes.Email), new ScopeDefinition(Scopes.Profile) };
        var consents = CreateConsents(pendingScopes: pendingScopes);

        _authSessionService
            .Setup(s => s.GetAvailableAuthSessions())
            .Returns(new[] { session }.ToAsyncEnumerable());

        _consentsProvider
            .Setup(p => p.GetUserConsentsAsync(TestTenant.Matched, request, session))
            .ReturnsAsync(consents);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        var consentRequired = Assert.IsType<ConsentRequired>(result);
        Assert.Equal(pendingScopes, consentRequired.RequiredUserConsents.Scopes);
    }

    [Fact]
    public async Task ProcessAsync_WithPendingResources_ShouldReturnConsentRequired()
    {
        var request = CreateRequest();
        var session = CreateAuthSession();
        var pendingResources = new[] { new ResourceDefinition(new Uri("https://api.example.com")) };
        var consents = CreateConsents(pendingResources: pendingResources);

        _authSessionService
            .Setup(s => s.GetAvailableAuthSessions())
            .Returns(new[] { session }.ToAsyncEnumerable());

        _consentsProvider
            .Setup(p => p.GetUserConsentsAsync(TestTenant.Matched, request, session))
            .ReturnsAsync(consents);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        var consentRequired = Assert.IsType<ConsentRequired>(result);
        Assert.Equal(pendingResources, consentRequired.RequiredUserConsents.Resources);
    }

    // The IUserConsentsProvider contract permits a narrower grant than the request, never a broader one.
    [Fact]
    public async Task ProcessAsync_GrantedScopeExceedsRequest_ShouldThrow()
    {
        // The extra scope stands for browser tampering the provider failed to intersect away
        var request = CreateRequest(responseType: [ResponseTypes.Code], scope: [Scopes.OpenId]);
        var session = CreateAuthSession();
        var consents = CreateConsents(
            grantedScopes: [new ScopeDefinition(Scopes.OpenId), new ScopeDefinition("admin")]);

        _authSessionService
            .Setup(s => s.GetAvailableAuthSessions())
            .Returns(new[] { session }.ToAsyncEnumerable());
        _consentsProvider
            .Setup(p => p.GetUserConsentsAsync(TestTenant.Matched, request, session))
            .ReturnsAsync(consents);
        _authorizationCodeService
            .Setup(s => s.GenerateAuthorizationCodeAsync(
                TestTenant.Matched,
                It.IsAny<AuthorizedGrant>(), request.ClientInfo.AuthorizationCodeExpiresIn))
            .ReturnsAsync("code");

        await Assert.ThrowsAsync<InvalidOperationException>(() => _processor.ProcessAsync(SingleIssuer.Tenant, request));
    }

    [Fact]
    public async Task ProcessAsync_GrantedResourceNotRequested_ShouldThrow()
    {
        var request = CreateRequest(responseType: [ResponseTypes.Code]);
        var session = CreateAuthSession();
        var consents = CreateConsents(
            grantedResources: [new ResourceDefinition(new Uri("https://api.example/admin"))]);

        _authSessionService
            .Setup(s => s.GetAvailableAuthSessions())
            .Returns(new[] { session }.ToAsyncEnumerable());
        _consentsProvider
            .Setup(p => p.GetUserConsentsAsync(TestTenant.Matched, request, session))
            .ReturnsAsync(consents);
        _authorizationCodeService
            .Setup(s => s.GenerateAuthorizationCodeAsync(
                TestTenant.Matched,
                It.IsAny<AuthorizedGrant>(), request.ClientInfo.AuthorizationCodeExpiresIn))
            .ReturnsAsync("code");

        await Assert.ThrowsAsync<InvalidOperationException>(() => _processor.ProcessAsync(SingleIssuer.Tenant, request));
    }
}
