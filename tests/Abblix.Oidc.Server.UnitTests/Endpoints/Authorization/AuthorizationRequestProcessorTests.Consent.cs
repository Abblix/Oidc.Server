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
using Abblix.Oidc.Server.Features.UserAuthentication;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Authorization;

public partial class AuthorizationRequestProcessorTests
{
    [Theory]
    [InlineData(-60)]
    [InlineData(null)]
    public async Task ProcessAsync_PromptConsentNotGivenOnItsPage_AsksForEveryScope(int? givenSecondsBeforeNow)
    {
        var request = CreateRequest(prompt: Prompts.Consent, scope: [Scopes.OpenId, Scopes.Email]);
        var session = CreateAuthSession();
        var granted = CreateConsents(grantedScopes: [.. request.Scope]) with
        {
            GivenAt = givenSecondsBeforeNow is { } seconds ? _timeProvider.GetUtcNow().AddSeconds(seconds) : null,
        };
        _authSessionService
            .Setup(s => s.GetAvailableAuthSessions())
            .Returns(new[] { session }.ToAsyncEnumerable());
        _consentsProvider
            .Setup(p => p.GetUserConsentsAsync(request, session))
            .ReturnsAsync(granted);

        var result = await _processor.ProcessAsync(request);

        var consentRequired = Assert.IsType<ConsentRequired>(result);
        Assert.Equal(request.Scope, consentRequired.RequiredUserConsents.Scopes);
        Assert.Equal(_timeProvider.GetUtcNow(), consentRequired.Model.Prompted![Prompts.Consent]);
    }

    [Fact]
    public async Task ProcessAsync_PromptConsentGivenWithoutTheEndUser_NeedsNoConsentPage()
    {
        var request = CreateRequest(prompt: Prompts.Consent, scope: [Scopes.OpenId, Scopes.Email]);
        var session = CreateAuthSession();
        var granted = await new NullConsentService().GetUserConsentsAsync(request, session);
        _authSessionService
            .Setup(s => s.GetAvailableAuthSessions())
            .Returns(new[] { session }.ToAsyncEnumerable());
        _consentsProvider
            .Setup(p => p.GetUserConsentsAsync(request, session))
            .ReturnsAsync(granted);
        _authSessionService.Setup(s => s.SignInAsync(It.IsAny<AuthSession>())).Returns(Task.CompletedTask);
        _authorizationCodeService
            .Setup(s => s.GenerateAuthorizationCodeAsync(It.IsAny<AuthorizedGrant>(), It.IsAny<TimeSpan>()))
            .ReturnsAsync("code");

        var result = await _processor.ProcessAsync(request);

        Assert.Equal(request.Model.Scope, Assert.IsType<SuccessfullyAuthenticated>(result).GrantedScopes);
    }

    [Fact]
    public async Task ProcessAsync_PromptConsentAlreadyOnItsPage_IsAnsweredByConsentGivenWithoutTheEndUser()
    {
        var request = CreateRequest(
            prompt: Prompts.Consent,
            scope: [Scopes.OpenId, Scopes.Email],
            promptedAt: _timeProvider.GetUtcNow().AddSeconds(-30));
        var session = CreateAuthSession();
        var granted = CreateConsents(grantedScopes: [.. request.Scope]) with { GivenWithoutEndUser = true };
        _authSessionService
            .Setup(s => s.GetAvailableAuthSessions())
            .Returns(new[] { session }.ToAsyncEnumerable());
        _consentsProvider
            .Setup(p => p.GetUserConsentsAsync(request, session))
            .ReturnsAsync(granted);
        _authSessionService.Setup(s => s.SignInAsync(It.IsAny<AuthSession>())).Returns(Task.CompletedTask);
        _authorizationCodeService
            .Setup(s => s.GenerateAuthorizationCodeAsync(It.IsAny<AuthorizedGrant>(), It.IsAny<TimeSpan>()))
            .ReturnsAsync("code");

        var result = await _processor.ProcessAsync(request);

        Assert.Equal(request.Model.Scope, Assert.IsType<SuccessfullyAuthenticated>(result).GrantedScopes);
    }

    [Fact]
    public async Task ProcessAsync_PromptConsentGivenOnItsPage_TakesTheHostsConsents()
    {
        var shownAt = _timeProvider.GetUtcNow();
        _timeProvider.Advance(TimeSpan.FromSeconds(10));
        var request = CreateRequest(prompt: Prompts.Consent, scope: [Scopes.OpenId, Scopes.Email], promptedAt: shownAt);
        var session = CreateAuthSession();
        var stillPending = new[] { new ScopeDefinition(Scopes.Email) };
        var consents = CreateConsents(pendingScopes: stillPending) with { GivenAt = shownAt.AddSeconds(5) };
        _authSessionService
            .Setup(s => s.GetAvailableAuthSessions())
            .Returns(new[] { session }.ToAsyncEnumerable());
        _consentsProvider
            .Setup(p => p.GetUserConsentsAsync(request, session))
            .ReturnsAsync(consents);

        var result = await _processor.ProcessAsync(request);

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
            .Setup(p => p.GetUserConsentsAsync(request, session))
            .ReturnsAsync(consents);
        _authSessionService.Setup(s => s.SignInAsync(It.IsAny<AuthSession>())).Returns(Task.CompletedTask);
        _authorizationCodeService
            .Setup(s => s.GenerateAuthorizationCodeAsync(It.IsAny<AuthorizedGrant>(), It.IsAny<TimeSpan>()))
            .ReturnsAsync("code");

        return (await _processor.ProcessAsync(request) as AuthorizationError)?.Error;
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

    // The provider gets the request's own array, so one narrowing it in place empties the set the
    // refusal is measured against, and a token with no authorization_details would be issued.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ProcessAsync_AConsentProviderEmptyingTheRequestInPlace_StillReturnsAccessDenied(bool givenByTheEndUser)
    {
        var requestedAd = new JsonArray(new JsonObject { ["type"] = "payment_initiation" });
        var request = CreateRequest(scope: [], authorizationDetails: requestedAd);
        var session = CreateAuthSession();
        var consents = new UserConsents
        {
            Granted = new ConsentDefinition([], []) { AuthorizationDetails = [] },
            GivenAt = givenByTheEndUser ? _timeProvider.GetUtcNow() : null,
        };
        _authSessionService
            .Setup(s => s.GetAvailableAuthSessions())
            .Returns(new[] { session }.ToAsyncEnumerable());
        _authSessionService.Setup(s => s.SignInAsync(It.IsAny<AuthSession>())).Returns(Task.CompletedTask);
        _consentsProvider
            .Setup(p => p.GetUserConsentsAsync(request, session))
            .Callback(() => requestedAd.Clear())
            .ReturnsAsync(consents);
        _authorizationCodeService
            .Setup(s => s.GenerateAuthorizationCodeAsync(It.IsAny<AuthorizedGrant>(), It.IsAny<TimeSpan>()))
            .ReturnsAsync("code");

        var result = await _processor.ProcessAsync(request);

        var error = Assert.IsType<AuthorizationError>(result);
        Assert.Equal(ErrorCodes.AccessDenied, error.Error);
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
}
