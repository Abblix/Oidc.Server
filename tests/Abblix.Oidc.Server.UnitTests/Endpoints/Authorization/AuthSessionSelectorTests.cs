// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Authorization;
using Abblix.Oidc.Server.Endpoints.Authorization.Interfaces;
using Abblix.Oidc.Server.Endpoints.Authorization.Validation;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Tokens.Revocation;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Features.PairwiseIdentifiers;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Microsoft.Extensions.Time.Testing;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Authorization;

/// <summary>
/// Pins how a request asking to choose an account is answered: the session the end user picked on the page goes on
/// alone, a login asked beside it is answered by an authentication on that page, sessions all picked since are asked
/// for again under a new stamp, and a session the request's filters left out sends the end user to log in.
/// </summary>
public class AuthSessionSelectorTests
{
    private static readonly DateTimeOffset Now = new(2026, 10, 6, 12, 0, 0, TimeSpan.Zero);
    private static readonly DateTimeOffset PageShownAt = Now.AddMinutes(-1);

    private readonly FakeTimeProvider _clock = new(Now);

    private Task<Abblix.Utils.Result<AuthSession, Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse>> SelectAsync(
        string[] prompt,
        IReadOnlyDictionary<string, DateTimeOffset>? prompted,
        TimeSpan? maxAge,
        params AuthSession[] sessions)
        => SelectAsync(prompt, prompted, maxAge, new ClientInfo(TestConstants.DefaultClientId), sessions);

    private Task<Abblix.Utils.Result<AuthSession, Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse>> SelectAsync(
        string[] prompt,
        IReadOnlyDictionary<string, DateTimeOffset>? prompted,
        TimeSpan? maxAge,
        ClientInfo clientInfo,
        params AuthSession[] sessions)
    {
        var service = new Mock<IAuthSessionService>();
        service.Setup(s => s.GetAvailableAuthSessions()).Returns(() => sessions.ToAsyncEnumerable());
        var cutoff = new Mock<IRevocationCutoffChecker>();
        cutoff.Setup(c => c.IsSessionRefusedAsync(TestTenant.Matched, It.IsAny<AuthSession>())).ReturnsAsync(false);

        var request = new ValidAuthorizationRequest(new AuthorizationValidationContext(new AuthorizationRequest
        {
            ClientId = TestConstants.DefaultClientId,
            ResponseType = [ResponseTypes.Code],
            RedirectUri = TestConstants.DefaultRedirectUri,
            Scope = [Scopes.OpenId],
            Prompt = prompt,
            Prompted = prompted is null ? null : new Dictionary<string, DateTimeOffset>(prompted),
            MaxAge = maxAge,
        })
        {
            Clients = Mock.Of<IClientInfoProvider>(),
            ClientInfo = clientInfo,
        });

        return new AuthSessionSelector(service.Object, cutoff.Object, new FixedSubjectTypeConverter(new SubjectTypeConverter()), _clock)
            .SelectAsync(SingleIssuer.Tenant, request);
    }

    private static AuthSession Session(string id, DateTimeOffset authenticatedAt, DateTimeOffset? signedInAt)
        => new("subject-" + id, id, authenticatedAt, "local") { SignedInAt = signedInAt };

    [Fact]
    public async Task TheSessionPickedOnThePage_GoesOnAlone()
    {
        var picked = Session("picked", Now.AddHours(-1), PageShownAt.AddSeconds(10));
        var other = Session("other", Now.AddHours(-1), Now.AddHours(-1));

        var result = await SelectAsync(
            [Prompts.SelectAccount], new Dictionary<string, DateTimeOffset> { [Prompts.SelectAccount] = PageShownAt },
            null, picked, other);

        Assert.True(result.TryGetSuccess(out var session));
        Assert.Equal(picked.SessionId, session.SessionId);
    }

    [Fact]
    public async Task SessionsAllPickedSinceThePage_AreAskedForAgainUnderANewStamp()
    {
        var first = Session("first", Now.AddHours(-1), PageShownAt.AddSeconds(10));
        var second = Session("second", Now.AddHours(-1), PageShownAt.AddSeconds(20));

        var result = await SelectAsync(
            [Prompts.SelectAccount], new Dictionary<string, DateTimeOffset> { [Prompts.SelectAccount] = PageShownAt },
            null, first, second);

        Assert.True(result.TryGetFailure(out var response));
        var selection = Assert.IsType<AccountSelectionRequired>(response);
        Assert.Equal(Now, selection.Model.Prompted![Prompts.SelectAccount]);
        Assert.Equal(2, selection.Users.Length);
    }

    /// <summary>
    /// Picking a session authenticated before the page answers the selection but not a login asked beside it.
    /// </summary>
    [Fact]
    public async Task PickingASessionAuthenticatedEarlier_LeavesTheLoginToCome()
    {
        var picked = Session("picked", Now.AddHours(-1), PageShownAt.AddSeconds(10));

        var result = await SelectAsync(
            [Prompts.Login, Prompts.SelectAccount],
            new Dictionary<string, DateTimeOffset>
            {
                [Prompts.SelectAccount] = PageShownAt,
                [Prompts.Login] = PageShownAt,
            },
            null, picked);

        Assert.True(result.TryGetFailure(out var response));
        Assert.IsType<LoginRequired>(response);
    }

    /// <summary>
    /// With no session at all, the selection page that sends the end user to sign in stamps the login asked beside
    /// it too, so the authentication done there answers both.
    /// </summary>
    [Fact]
    public async Task WithoutAnySession_TheSelectionPageStampsTheLoginAskedBesideIt()
    {
        var result = await SelectAsync([Prompts.SelectAccount, Prompts.Login], null, null);

        Assert.True(result.TryGetFailure(out var response));
        var selection = Assert.IsType<AccountSelectionRequired>(response);
        Assert.Equal(Now, selection.Model.Prompted![Prompts.SelectAccount]);
        Assert.Equal(Now, selection.Model.Prompted[Prompts.Login]);
        Assert.Empty(selection.Users);
    }

    /// <summary>
    /// A login page shown before the selection page keeps its own stamp, so the authentication done on it still
    /// answers the login once the end user has chosen the account.
    /// </summary>
    [Fact]
    public async Task TheSelectionPage_KeepsAnEarlierLoginStamp()
    {
        var authenticated = Session("fresh", PageShownAt.AddSeconds(10), PageShownAt.AddSeconds(10));

        var result = await SelectAsync(
            [Prompts.SelectAccount, Prompts.Login],
            new Dictionary<string, DateTimeOffset> { [Prompts.Login] = PageShownAt },
            null, authenticated);

        Assert.True(result.TryGetFailure(out var response));
        var selection = Assert.IsType<AccountSelectionRequired>(response);
        Assert.Equal(PageShownAt, selection.Model.Prompted![Prompts.Login]);
    }

    /// <summary>
    /// A session the request's filters leave out could not get past them by being chosen again, so the end user is
    /// sent to log in rather than round the selection page.
    /// </summary>
    [Fact]
    public async Task ASessionTheFiltersLeftOut_SendsToLogin()
    {
        var tooOld = Session("old", Now.AddHours(-2), Now.AddHours(-2));

        var result = await SelectAsync([Prompts.SelectAccount], null, TimeSpan.FromMinutes(5), tooOld);

        Assert.True(result.TryGetFailure(out var response));
        Assert.IsType<LoginRequired>(response);
    }

    /// <summary>
    /// The login page a filtered-out session leads to stamps the login asked and leaves the account selection
    /// unstamped: a login page may sign the end user in without asking anything, so it does not answer a selection.
    /// </summary>
    [Theory]
    [InlineData(Prompts.SelectAccount, Prompts.Login)]
    [InlineData(Prompts.SelectAccount)]
    public async Task ASessionTheFiltersLeftOut_LeavesTheSelectionUnstampedOnTheLoginPage(params string[] prompt)
    {
        var tooOld = Session("old", Now.AddHours(-2), Now.AddHours(-2));

        var result = await SelectAsync(prompt, null, TimeSpan.FromMinutes(5), tooOld);

        Assert.True(result.TryGetFailure(out var response));
        var login = Assert.IsType<LoginRequired>(response);
        Assert.False(login.Model.Prompted?.ContainsKey(Prompts.SelectAccount) ?? false);
    }

    /// <summary>
    /// After the login page, the account the end user signed in to there is offered on the selection page rather
    /// than taken as chosen, whatever the login page did to sign them in.
    /// </summary>
    [Theory]
    [InlineData(Prompts.SelectAccount, Prompts.Login)]
    [InlineData(Prompts.SelectAccount)]
    public async Task ASessionSignedInOnTheLoginPage_IsOfferedOnTheSelectionPage(params string[] prompt)
    {
        var tooOld = Session("old", Now.AddHours(-2), Now.AddHours(-2));
        var first = await SelectAsync(prompt, null, TimeSpan.FromMinutes(5), tooOld);
        Assert.True(first.TryGetFailure(out var toLogin));
        var signedIn = Session("fresh", Now.AddSeconds(10), Now.AddSeconds(10));

        var result = await SelectAsync(
            prompt, Assert.IsType<LoginRequired>(toLogin).Model.Prompted, TimeSpan.FromMinutes(5), signedIn);

        Assert.True(result.TryGetFailure(out var response));
        var selection = Assert.IsType<AccountSelectionRequired>(response);
        Assert.Equal([signedIn.SessionId], selection.Users.Select(user => user.SessionId));
    }

    /// <summary>
    /// How long after the server sent the end user to a page the request comes back with the session authenticated
    /// there: longer than any max_age the rows below set.
    /// </summary>
    private static readonly TimeSpan LoginTook = TimeSpan.FromMinutes(1);

    /// <summary>
    /// The page the request is sent to first, the session the end user authenticates there, and the answer to the
    /// request coming back <see cref="LoginTook"/> later, past its max_age.
    /// </summary>
    private async Task<Abblix.Utils.Result<AuthSession, Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse>> ComeBackAfterTheLoginAsync(
        string[] prompt,
        TimeSpan? maxAge,
        ClientInfo clientInfo,
        params AuthSession[] sessions)
    {
        var first = await SelectAsync(prompt, null, maxAge, clientInfo, sessions);
        Assert.True(first.TryGetFailure(out var sentToPage));
        _clock.Advance(LoginTook);
        var authenticatedThere = Session("fresh", Now.AddSeconds(10), Now.AddSeconds(10));

        return await SelectAsync(prompt, sentToPage.Model.Prompted, maxAge, clientInfo, authenticatedThere);
    }

    /// <summary>
    /// OpenID Connect Core 1.0 section 3.1.2.1 has the server attempt to re-authenticate an end user authenticated
    /// longer ago than max_age; a session authenticated on the login page the request was sent to is that
    /// re-authentication, so it answers the request however long the login took. max_age=0, which the same section
    /// calls equivalent to prompt=login, leaves no other session to answer it.
    /// </summary>
    [Theory]
    [InlineData(1)]
    [InlineData(0)]
    public async Task ASessionAuthenticatedOnTheLoginPage_AnswersMaxAge_HoweverLongTheLoginTook(int maxAgeSeconds)
    {
        var tooOld = Session("old", Now.AddHours(-2), Now.AddHours(-2));

        var result = await ComeBackAfterTheLoginAsync(
            [], TimeSpan.FromSeconds(maxAgeSeconds), new ClientInfo(TestConstants.DefaultClientId), tooOld);

        Assert.True(result.TryGetSuccess(out var session), $"the request was answered with {result}");
        Assert.Equal("fresh", session.SessionId);
    }

    /// <summary>
    /// The client's registered default_max_age (OpenID Connect Dynamic Client Registration 1.0 section 2) stands for
    /// an absent max_age, so a session authenticated on the login page answers it alike.
    /// </summary>
    [Fact]
    public async Task ASessionAuthenticatedOnTheLoginPage_AnswersDefaultMaxAge_HoweverLongTheLoginTook()
    {
        var tooOld = Session("old", Now.AddHours(-2), Now.AddHours(-2));
        var client = new ClientInfo(TestConstants.DefaultClientId) { DefaultMaxAge = TimeSpan.FromSeconds(1) };

        var result = await ComeBackAfterTheLoginAsync([], null, client, tooOld);

        Assert.True(result.TryGetSuccess(out var session), $"the request was answered with {result}");
        Assert.Equal("fresh", session.SessionId);
    }

    /// <summary>
    /// prompt=login beside max_age is answered by the one login both ask for.
    /// </summary>
    [Fact]
    public async Task PromptLoginBesideMaxAge_IsAnsweredByOneLogin()
    {
        var tooOld = Session("old", Now.AddHours(-2), Now.AddHours(-2));

        var result = await ComeBackAfterTheLoginAsync(
            [Prompts.Login], TimeSpan.FromSeconds(1), new ClientInfo(TestConstants.DefaultClientId), tooOld);

        Assert.True(result.TryGetSuccess(out var session), $"the request was answered with {result}");
        Assert.Equal("fresh", session.SessionId);
    }

    /// <summary>
    /// The account created on the registration page answers max_age as a login does: the end user authenticated
    /// there for this request.
    /// </summary>
    [Fact]
    public async Task AnAccountCreatedOnTheRegistrationPage_AnswersMaxAge_HoweverLongTheCreationTook()
    {
        var result = await ComeBackAfterTheLoginAsync(
            [Prompts.Create], TimeSpan.FromSeconds(1), new ClientInfo(TestConstants.DefaultClientId));

        Assert.True(result.TryGetSuccess(out var session), $"the request was answered with {result}");
        Assert.Equal("fresh", session.SessionId);
    }

    /// <summary>
    /// With nobody signed in the account selection page is where the end user signs in, and a session authenticated
    /// there answers max_age without a second login.
    /// </summary>
    [Fact]
    public async Task ASessionAuthenticatedOnTheSelectionPage_AnswersMaxAge_HoweverLongTheSignInTook()
    {
        var result = await ComeBackAfterTheLoginAsync(
            [Prompts.SelectAccount], TimeSpan.FromSeconds(1), new ClientInfo(TestConstants.DefaultClientId));

        Assert.True(result.TryGetSuccess(out var session), $"the request was answered with {result}");
        Assert.Equal("fresh", session.SessionId);
    }

    /// <summary>
    /// A session authenticated on the login page answers max_age but not an authentication level the request
    /// requires: one recording no level, or none of those required, is still left out, and the end user is sent to log
    /// in again.
    /// </summary>
    [Fact]
    public async Task ASessionAuthenticatedOnTheLoginPage_WithoutTheRequiredLevel_IsStillLeftOut()
    {
        var tooOld = Session("old", Now.AddHours(-2), Now.AddHours(-2));
        var client = new ClientInfo(TestConstants.DefaultClientId) { DefaultAcrValues = ["strong"] };

        var result = await ComeBackAfterTheLoginAsync([], TimeSpan.FromSeconds(1), client, tooOld);

        Assert.True(result.TryGetFailure(out var response), $"the request was answered with {result}");
        Assert.IsType<LoginRequired>(response);
    }

    /// <summary>
    /// A session authenticated before the server sent the end user to log in is no answer to the login, so max_age
    /// still leaves it out and the end user is sent to log in again.
    /// </summary>
    [Fact]
    public async Task ASessionAuthenticatedBeforeTheLoginPage_IsStillLeftOutByMaxAge()
    {
        var beforeThePage = Session("before", PageShownAt.AddSeconds(-2), PageShownAt.AddSeconds(-2));

        var result = await SelectAsync(
            [], new Dictionary<string, DateTimeOffset> { [Prompts.Login] = PageShownAt },
            TimeSpan.FromSeconds(1), beforeThePage);

        Assert.True(result.TryGetFailure(out var response));
        Assert.IsType<LoginRequired>(response);
    }

    /// <summary>
    /// A silent request whose only session max_age leaves out cannot show a login page, so it is answered with
    /// login_required.
    /// </summary>
    [Fact]
    public async Task ASilentRequest_WithAnExpiredSession_IsAnsweredLoginRequired()
    {
        var tooOld = Session("old", Now.AddHours(-2), Now.AddHours(-2));

        var result = await SelectAsync([Prompts.None], null, TimeSpan.FromSeconds(1), tooOld);

        Assert.True(result.TryGetFailure(out var response));
        Assert.Equal(ErrorCodes.LoginRequired, Assert.IsType<AuthorizationError>(response).Error);
    }

    /// <summary>
    /// A request naming its end user by the pseudonym a pairwise client knows selects that end user's session, and
    /// the pseudonym is the one of the tenant the request is served at: the converter answers it for that tenant
    /// alone. Both parameters naming an end user, id_token_hint and a requested sub claim, bind alike.
    /// </summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task APairwiseHint_SelectsTheSessionByThePseudonymOfTheServingTenant(bool byIdTokenHint)
    {
        const string pseudonym = "pseudonym-of-the-end-user";
        var session = Session("named", Now.AddHours(-1), Now.AddHours(-1));
        var client = new ClientInfo(TestConstants.DefaultClientId) { SubjectType = SubjectTypes.Pairwise };

        var service = new Mock<IAuthSessionService>();
        service.Setup(s => s.GetAvailableAuthSessions()).Returns(() => new[] { session }.ToAsyncEnumerable());
        var cutoff = new Mock<IRevocationCutoffChecker>();
        cutoff.Setup(c => c.IsSessionRefusedAsync(TestTenant.Matched, It.IsAny<AuthSession>())).ReturnsAsync(false);
        var subjects = new Mock<ISubjectTypeConverter>();
        subjects.Setup(s => s.Convert(TestTenant.Matched, session.Subject, client)).Returns(pseudonym);

        var request = new ValidAuthorizationRequest(new AuthorizationValidationContext(new AuthorizationRequest
        {
            ClientId = TestConstants.DefaultClientId,
            ResponseType = [ResponseTypes.Code],
            RedirectUri = TestConstants.DefaultRedirectUri,
            Scope = [Scopes.OpenId],
        })
        {
            Clients = Mock.Of<IClientInfoProvider>(),
            ClientInfo = client,
        })
        {
            IdTokenHintSubject = byIdTokenHint ? pseudonym : null,
            RequestedSubjects = byIdTokenHint ? null : [pseudonym],
        };

        var result = await new AuthSessionSelector(service.Object, cutoff.Object, subjects.Object, _clock)
            .SelectAsync(SingleIssuer.Tenant, request);

        Assert.True(result.TryGetSuccess(out var selected));
        Assert.Equal(session.SessionId, selected.SessionId);
    }
}
