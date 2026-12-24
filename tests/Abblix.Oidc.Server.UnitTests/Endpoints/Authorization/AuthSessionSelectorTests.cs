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

    // The earlier stamp stands, so the authentication done on that page still answers the login.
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

    // A filtered-out session cannot pass the filters by being chosen again, so the end user logs in.
    [Fact]
    public async Task ASessionTheFiltersLeftOut_SendsToLogin()
    {
        var tooOld = Session("old", Now.AddHours(-2), Now.AddHours(-2));

        var result = await SelectAsync([Prompts.SelectAccount], null, TimeSpan.FromMinutes(5), tooOld);

        Assert.True(result.TryGetFailure(out var response));
        Assert.IsType<LoginRequired>(response);
    }

    // A login page may sign the end user in without asking anything, so it answers no selection.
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

    // Longer than any max_age the tests set.
    private static readonly TimeSpan LoginTook = TimeSpan.FromMinutes(1);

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

    // OpenID Connect Core 1.0 section 3.1.2.1: authenticating on the login page the request was sent
    // to is the re-authentication max_age asks for, however long the login took.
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

    // default_max_age (OpenID Connect Dynamic Client Registration 1.0 section 2) stands for an absent
    // max_age.
    [Fact]
    public async Task ASessionAuthenticatedOnTheLoginPage_AnswersDefaultMaxAge_HoweverLongTheLoginTook()
    {
        var tooOld = Session("old", Now.AddHours(-2), Now.AddHours(-2));
        var client = new ClientInfo(TestConstants.DefaultClientId) { DefaultMaxAge = TimeSpan.FromSeconds(1) };

        var result = await ComeBackAfterTheLoginAsync([], null, client, tooOld);

        Assert.True(result.TryGetSuccess(out var session), $"the request was answered with {result}");
        Assert.Equal("fresh", session.SessionId);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AMaxAgeLongerThanTheCalendar_LeavesEverySessionIn(bool registered)
    {
        var client = new ClientInfo(TestConstants.DefaultClientId) { DefaultMaxAge = registered ? TimeSpan.MaxValue : null };

        var result = await SelectAsync(
            [], null, registered ? null : TimeSpan.MaxValue, client, Session("old", Now.AddYears(-1), Now.AddYears(-1)));

        Assert.True(result.TryGetSuccess(out var session), $"the request was answered with {result}");
        Assert.Equal("old", session.SessionId);
    }

    [Fact]
    public async Task PromptLoginBesideMaxAge_IsAnsweredByOneLogin()
    {
        var tooOld = Session("old", Now.AddHours(-2), Now.AddHours(-2));

        var result = await ComeBackAfterTheLoginAsync(
            [Prompts.Login], TimeSpan.FromSeconds(1), new ClientInfo(TestConstants.DefaultClientId), tooOld);

        Assert.True(result.TryGetSuccess(out var session), $"the request was answered with {result}");
        Assert.Equal("fresh", session.SessionId);
    }

    [Fact]
    public async Task AnAccountCreatedOnTheRegistrationPage_AnswersMaxAge_HoweverLongTheCreationTook()
    {
        var result = await ComeBackAfterTheLoginAsync(
            [Prompts.Create], TimeSpan.FromSeconds(1), new ClientInfo(TestConstants.DefaultClientId));

        Assert.True(result.TryGetSuccess(out var session), $"the request was answered with {result}");
        Assert.Equal("fresh", session.SessionId);
    }

    [Fact]
    public async Task ASessionAuthenticatedOnTheSelectionPage_AnswersMaxAge_HoweverLongTheSignInTook()
    {
        var result = await ComeBackAfterTheLoginAsync(
            [Prompts.SelectAccount], TimeSpan.FromSeconds(1), new ClientInfo(TestConstants.DefaultClientId));

        Assert.True(result.TryGetSuccess(out var session), $"the request was answered with {result}");
        Assert.Equal("fresh", session.SessionId);
    }

    [Fact]
    public async Task ASessionAuthenticatedOnTheLoginPage_WithoutTheRequiredLevel_IsStillLeftOut()
    {
        var tooOld = Session("old", Now.AddHours(-2), Now.AddHours(-2));
        var client = new ClientInfo(TestConstants.DefaultClientId) { DefaultAcrValues = ["strong"] };

        var result = await ComeBackAfterTheLoginAsync([], TimeSpan.FromSeconds(1), client, tooOld);

        Assert.True(result.TryGetFailure(out var response), $"the request was answered with {result}");
        Assert.IsType<LoginRequired>(response);
    }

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

    [Fact]
    public async Task ASilentRequest_WithAnExpiredSession_IsAnsweredLoginRequired()
    {
        var tooOld = Session("old", Now.AddHours(-2), Now.AddHours(-2));

        var result = await SelectAsync([Prompts.None], null, TimeSpan.FromSeconds(1), tooOld);

        Assert.True(result.TryGetFailure(out var response));
        Assert.Equal(ErrorCodes.LoginRequired, Assert.IsType<AuthorizationError>(response).Error);
    }

    // The pairwise pseudonym is the one of the serving tenant; id_token_hint and a requested sub claim
    // bind alike.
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
