// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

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
    private static readonly TimeSpan ShortMaxAge = TimeSpan.FromMinutes(1);

    private static readonly TimeSpan PageAfterTheLoginTook = TimeSpan.FromMinutes(5);

    // OpenID Connect Core 1.0 section 3.1.2.1: once re-authenticated, the time spent on a later page
    // is no new max_age check, so the login's stamp is carried forward.
    [Fact]
    public async Task ProcessAsync_LoginForMaxAge_StillAnswersItAfterTheConsentPage()
    {
        var pending = true;
        var (request, backFromLogin) = await LogInForShortMaxAgeAsync(() => pending);

        var toConsent = Assert.IsType<ConsentRequired>(
            await _processor.ProcessAsync(backFromLogin));
        _timeProvider.Advance(PageAfterTheLoginTook);
        pending = false;

        var result = await _processor.ProcessAsync(request with { Model = toConsent.Model });

        Assert.IsType<SuccessfullyAuthenticated>(result);
    }

    private void SessionsAre(params AuthSession[] sessions) => _authSessionService
        .Setup(s => s.GetAvailableAuthSessions())
        .Returns(() => sessions.ToAsyncEnumerable());

    private async Task<(ValidAuthorizationRequest Request, ValidAuthorizationRequest BackFromLogin)>
        LogInForShortMaxAgeAsync(Func<bool> consentPending)
    {
        var request = CreateRequest(maxAge: ShortMaxAge, scope: [Scopes.OpenId, Scopes.Email]);
        SessionsAre(CreateAuthSession("old", authTime: _timeProvider.GetUtcNow().AddHours(-2)));

        var toLogin = Assert.IsType<LoginRequired>(await _processor.ProcessAsync(request));

        _timeProvider.Advance(TimeSpan.FromSeconds(10));
        var loggedIn = CreateAuthSession("fresh", authTime: _timeProvider.GetUtcNow());
        SessionsAre(loggedIn);

        // The login page sends the request back a little after the authentication, so a page after it is shown
        // later than the login was done
        _timeProvider.Advance(TimeSpan.FromSeconds(5));
        _consentsProvider
            .Setup(p => p.GetUserConsentsAsync(It.IsAny<ValidAuthorizationRequest>(), loggedIn))
            .ReturnsAsync(() => consentPending()
                ? CreateConsents(pendingScopes: [new ScopeDefinition(Scopes.Email)])
                : CreateConsents(grantedScopes: [.. request.Scope]));
        _authSessionService.Setup(s => s.SignInAsync(It.IsAny<AuthSession>())).Returns(Task.CompletedTask);
        _authorizationCodeService
            .Setup(s => s.GenerateAuthorizationCodeAsync(
                It.IsAny<AuthorizedGrant>(),
                request.ClientInfo.AuthorizationCodeExpiresIn))
            .ReturnsAsync("code");

        return (request, request with { Model = toLogin.Model });
    }
}
