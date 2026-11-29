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
using Abblix.Oidc.Server.Endpoints.Authorization.Interfaces;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.Consents;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Authorization;

public partial class AuthorizationRequestProcessorTests
{
    /// <summary>
    /// The request's max_age, shorter than the time the end user spends on the pages after the login.
    /// </summary>
    private static readonly TimeSpan ShortMaxAge = TimeSpan.FromMinutes(1);

    /// <summary>
    /// How long the end user stays on the page after the login: longer than <see cref="ShortMaxAge"/>.
    /// </summary>
    private static readonly TimeSpan PageAfterTheLoginTook = TimeSpan.FromMinutes(5);

    /// <summary>
    /// The login done in answer to a request satisfies its max_age to the end of the flow, as it answers prompt=login:
    /// OpenID Connect Core 1.0 section 3.1.2.1 has the server re-authenticate an end user authenticated longer ago,
    /// and once it has, the time spent on a later page is no new max_age check. The consent page carries the login's
    /// stamp forward, and the request coming back from it past max_age is issued its code.
    /// </summary>
    [Fact]
    public async Task ProcessAsync_LoginForMaxAge_StillAnswersItAfterTheConsentPage()
    {
        var pending = true;
        var (request, backFromLogin) = await LogInForShortMaxAgeAsync(() => pending);

        var toConsent = Assert.IsType<ConsentRequired>(
            await _processor.ProcessAsync(SingleIssuer.Tenant, backFromLogin));
        _timeProvider.Advance(PageAfterTheLoginTook);
        pending = false;

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request with { Model = toConsent.Model });

        Assert.IsType<SuccessfullyAuthenticated>(result);
    }

    /// <summary>
    /// The host's interaction page after the login carries the login's stamp forward alike, so the request coming
    /// back from it past max_age is issued its code.
    /// </summary>
    [Fact]
    public async Task ProcessAsync_LoginForMaxAge_StillAnswersItAfterTheInteractionPage()
    {
        var (request, backFromLogin) = await LogInForShortMaxAgeAsync(() => false);
        var stepOwed = true;
        _interactionRequirement
            .Setup(r => r.IsRequiredAsync(
                TestTenant.Matched,
                It.IsAny<ValidAuthorizationRequest>(),
                It.IsAny<AuthSession>()))
            .ReturnsAsync(() => stepOwed);

        var toInteraction = Assert.IsType<InteractionRequired>(
            await _processor.ProcessAsync(SingleIssuer.Tenant, backFromLogin));
        _timeProvider.Advance(PageAfterTheLoginTook);
        stepOwed = false;

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request with { Model = toInteraction.Model });

        Assert.IsType<SuccessfullyAuthenticated>(result);
    }

    /// <summary>
    /// A request with <see cref="ShortMaxAge"/> sent to log in past an old session, the session the end user
    /// authenticates there, and the request coming back from the login page with it; the consent it is still owed is
    /// what <paramref name="consentPending"/> says at each read.
    /// </summary>
    private async Task<(ValidAuthorizationRequest Request, ValidAuthorizationRequest BackFromLogin)>
        LogInForShortMaxAgeAsync(Func<bool> consentPending)
    {
        var request = CreateRequest(maxAge: ShortMaxAge, scope: [Scopes.OpenId, Scopes.Email]);
        SessionsAre(CreateAuthSession("old", authTime: _timeProvider.GetUtcNow().AddHours(-2)));

        var toLogin = Assert.IsType<LoginRequired>(await _processor.ProcessAsync(SingleIssuer.Tenant, request));

        _timeProvider.Advance(TimeSpan.FromSeconds(10));
        var loggedIn = CreateAuthSession("fresh", authTime: _timeProvider.GetUtcNow());
        SessionsAre(loggedIn);

        // The login page sends the request back a little after the authentication, so a page after it is shown
        // later than the login was done
        _timeProvider.Advance(TimeSpan.FromSeconds(5));
        _consentsProvider
            .Setup(p => p.GetUserConsentsAsync(TestTenant.Matched, It.IsAny<ValidAuthorizationRequest>(), loggedIn))
            .ReturnsAsync(() => consentPending()
                ? CreateConsents(pendingScopes: [new ScopeDefinition(Scopes.Email)])
                : CreateConsents(grantedScopes: [.. request.Scope]));
        _authorizationCodeService
            .Setup(s => s.GenerateAuthorizationCodeAsync(
                TestTenant.Matched,
                It.IsAny<AuthorizedGrant>(),
                request.ClientInfo.AuthorizationCodeExpiresIn))
            .ReturnsAsync("code");

        return (request, request with { Model = toLogin.Model });
    }
}
