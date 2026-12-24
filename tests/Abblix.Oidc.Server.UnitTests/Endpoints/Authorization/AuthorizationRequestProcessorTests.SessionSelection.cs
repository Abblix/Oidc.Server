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
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Authorization;

public partial class AuthorizationRequestProcessorTests
{
    [Fact]
    public async Task ProcessAsync_WithNoSessionsAndPromptNone_ShouldReturnLoginRequired()
    {
        var request = CreateRequest(prompt: [Prompts.None]);

        _authSessionService
            .Setup(s => s.GetAvailableAuthSessions())
            .Returns(AsyncEnumerable.Empty<AuthSession>());

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        var error = Assert.IsType<AuthorizationError>(result);
        Assert.Equal(ErrorCodes.LoginRequired, error.Error);
    }

    [Fact]
    public async Task ProcessAsync_WithPromptNoneAndAHintNamingOneOfTwoSessions_UsesThatOne()
    {
        var request = CreateRequest(prompt: [Prompts.None], idTokenHintSubject: "user_2");

        _authSessionService
            .Setup(s => s.GetAvailableAuthSessions())
            .Returns(new[] { Session("user_1"), Session("user_2") }.ToAsyncEnumerable());

        // Captured rather than judged on the outcome: "not an error" would hold equally if the server had
        // picked the other session.
        AuthSession? chosen = null;
        _consentsProvider
            .Setup(p => p.GetUserConsentsAsync(TestTenant.Matched, request, It.IsAny<AuthSession>()))
            .Callback((TenantDefinition _, ValidAuthorizationRequest _, AuthSession session) => chosen = session)
            .ReturnsAsync(new UserConsents
            {
                // Pending consent stops the flow right after the session is chosen, which is all this test is about
                Pending = new ConsentDefinition([new ScopeDefinition(Scopes.OpenId)], []),
            });

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.NotNull(chosen);
        Assert.Equal("user_2", chosen.Subject);

        // And the request got that far rather than being refused for want of a choice.
        var error = Assert.IsType<AuthorizationError>(result);
        Assert.Equal(ErrorCodes.ConsentRequired, error.Error);
    }

    // OpenID Connect Core 1.0 section 3.1.2.1: if the end user the ID Token identifies is not logged
    // in, the server "MUST return an error, such as login_required".
    [Fact]
    public async Task ProcessAsync_WithPromptNoneAndAHintNamingNobodyLoggedIn_ShouldReturnLoginRequired()
    {
        var request = CreateRequest(prompt: [Prompts.None], idTokenHintSubject: "somebody-else");

        _authSessionService
            .Setup(s => s.GetAvailableAuthSessions())
            .Returns(new[] { Session("user_1"), Session("user_2") }.ToAsyncEnumerable());

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        var error = Assert.IsType<AuthorizationError>(result);
        Assert.Equal(ErrorCodes.LoginRequired, error.Error);
    }

    // Control for the hint tests: without a hint the same two sessions still refuse.
    [Fact]
    public async Task ProcessAsync_WithPromptNoneAndNoHint_StillRefusesToChoose()
    {
        var request = CreateRequest(prompt: [Prompts.None]);

        _authSessionService
            .Setup(s => s.GetAvailableAuthSessions())
            .Returns(new[] { Session("user_1"), Session("user_2") }.ToAsyncEnumerable());

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        var error = Assert.IsType<AuthorizationError>(result);
        Assert.Equal(ErrorCodes.AccountSelectionRequired, error.Error);
    }

    // A subject is an opaque identifier compared exactly, and a host may mint two differing only in case
    [Fact]
    public async Task ProcessAsync_WithAHintDifferingOnlyInCase_ShouldReturnLoginRequired()
    {
        var request = CreateRequest(prompt: [Prompts.None], idTokenHintSubject: "USER_1");

        _authSessionService
            .Setup(s => s.GetAvailableAuthSessions())
            .Returns(new[] { Session("user_1") }.ToAsyncEnumerable());

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        var error = Assert.IsType<AuthorizationError>(result);
        Assert.Equal(ErrorCodes.LoginRequired, error.Error);
    }

    private static AuthSession Session(string subject)
        => new(subject, $"session-of-{subject}", TimeProvider.System.GetUtcNow(), "local");

    // Initiating User Registration via OpenID Connect 1.0: without its own arm, prompt=create reads as
    // an ordinary login and the registration intent is lost.
    [Fact]
    public async Task ProcessAsync_WithPromptCreate_NoSessions_ShouldReturnRegistrationRequired()
    {
        var request = CreateRequest(prompt: [Prompts.Create]);

        _authSessionService
            .Setup(s => s.GetAvailableAuthSessions())
            .Returns(AsyncEnumerable.Empty<AuthSession>());

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.IsType<RegistrationRequired>(result);
    }

    // Initiating User Registration via OpenID Connect 1.0: registration is shown even with a session.
    [Fact]
    public async Task ProcessAsync_WithPromptCreate_ExistingSession_ShouldReturnRegistrationRequired()
    {
        var request = CreateRequest(prompt: [Prompts.Create]);

        _authSessionService
            .Setup(s => s.GetAvailableAuthSessions())
            .Returns(new[] { CreateAuthSession() }.ToAsyncEnumerable());

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.IsType<RegistrationRequired>(result);
    }

    // OpenID Connect Dynamic Client Registration 1.0 section 2: default_max_age applies when the
    // request omits max_age.
    [Fact]
    public async Task ProcessAsync_WithoutMaxAge_AppliesClientDefaultMaxAge()
    {
        var now = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
        _timeProvider.SetUtcNow(now);
        var request = CreateRequest(prompt: [Prompts.None], defaultMaxAge: TimeSpan.FromMinutes(5));
        var staleSession = CreateAuthSession("stale", authTime: now - TimeSpan.FromHours(1));

        _authSessionService
            .Setup(s => s.GetAvailableAuthSessions())
            .Returns(new[] { staleSession }.ToAsyncEnumerable());

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        var error = Assert.IsType<AuthorizationError>(result);
        Assert.Equal(ErrorCodes.LoginRequired, error.Error);
    }

    // OpenID Connect Dynamic Client Registration 1.0 section 2: default_acr_values apply when the
    // request omits acr_values.
    [Fact]
    public async Task ProcessAsync_WithoutAcrValues_AppliesClientDefaultAcrValues()
    {
        var request = CreateRequest(prompt: [Prompts.None], defaultAcrValues: ["high"]);
        var session = CreateAuthSession("s1", acr: "low");

        _authSessionService
            .Setup(s => s.GetAvailableAuthSessions())
            .Returns(new[] { session }.ToAsyncEnumerable());

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        var error = Assert.IsType<AuthorizationError>(result);
        Assert.Equal(ErrorCodes.LoginRequired, error.Error);
    }

    [Fact]
    public async Task ProcessAsync_WithMultipleSessionsAndPromptNone_ShouldReturnAccountSelectionRequired()
    {
        var request = CreateRequest(prompt: [Prompts.None]);
        var sessions = new[] { CreateAuthSession("s1"), CreateAuthSession("s2") };

        _authSessionService
            .Setup(s => s.GetAvailableAuthSessions())
            .Returns(sessions.ToAsyncEnumerable());

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        var error = Assert.IsType<AuthorizationError>(result);
        Assert.Equal(ErrorCodes.AccountSelectionRequired, error.Error);
    }

    // The request comes back as sent, stamped with the moment the end user was sent to log in, though
    // it asks for no login.
    [Fact]
    public async Task ProcessAsync_WithNoSessions_ShouldReturnLoginRequired()
    {
        var request = CreateRequest();

        _authSessionService
            .Setup(s => s.GetAvailableAuthSessions())
            .Returns(AsyncEnumerable.Empty<AuthSession>());

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        var loginRequired = Assert.IsType<LoginRequired>(result);
        Assert.Equal(request.Model with { Prompted = loginRequired.Model.Prompted }, loginRequired.Model);
        Assert.Equal(_timeProvider.GetUtcNow(), loginRequired.Model.Prompted![Prompts.Login]);
    }

    [Fact]
    public async Task ProcessAsync_WithPromptLogin_ShouldReturnLoginRequired()
    {
        var request = CreateRequest(prompt: [Prompts.Login]);
        var session = CreateAuthSession();

        _authSessionService
            .Setup(s => s.GetAvailableAuthSessions())
            .Returns(new[] { session }.ToAsyncEnumerable());

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.IsType<LoginRequired>(result);
    }

    // The end user is sent once no session held passes for one opened on that page, and no later than two seconds on.
    [Theory]
    [InlineData(Prompts.Login, -1, 0)]
    [InlineData(Prompts.Login, 0, 1)]
    [InlineData(Prompts.Login, 1, 2)]
    [InlineData(Prompts.Login, 60, 2)]
    [InlineData(Prompts.Create, -1, 0)]
    [InlineData(Prompts.Create, 0, 1)]
    public async Task PromptLoginOrCreate_StampsRequestWhenSendingEndUser(
        string prompt, int heldFromNowInSeconds, int sentInSeconds)
    {
        var start = _timeProvider.GetUtcNow();
        var held = CreateAuthSession(authTime: start.AddSeconds(heldFromNowInSeconds));
        _authSessionService
            .Setup(s => s.GetAvailableAuthSessions())
            .Returns(new[] { held }.ToAsyncEnumerable());

        var sending = _processor.ProcessAsync(SingleIssuer.Tenant, CreateRequest(prompt: [prompt]));
        for (var second = 0; second < sentInSeconds; second++)
        {
            Assert.False(sending.IsCompleted);
            _timeProvider.Advance(TimeSpan.FromSeconds(1));
        }

        var result = await sending.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);
        Assert.Equal(start.AddSeconds(sentInSeconds), result.Model.Prompted![prompt]);
    }

    // A timer counts whole milliseconds, and may end before the moment it was set for, as with the clock put back.
    [Theory]
    [InlineData(600_500, 0, 399, 1)]
    [InlineData(600_000, 5, 400, 5)]
    public async Task PromptLogin_IsNotSentBeforeTheNextSecondBegins(
        int askedAtMicroseconds, int putBackMilliseconds, int waitedMilliseconds, int leftMilliseconds)
    {
        _timeProvider.Advance(TimeSpan.FromMicroseconds(askedAtMicroseconds));
        var held = CreateAuthSession(authTime: _timeProvider.GetUtcNow());
        _authSessionService
            .Setup(s => s.GetAvailableAuthSessions())
            .Returns(new[] { held }.ToAsyncEnumerable());

        var sending = _processor.ProcessAsync(SingleIssuer.Tenant, CreateRequest(prompt: [Prompts.Login]));
        _timeProvider.AdjustTime(_timeProvider.GetUtcNow().AddMilliseconds(-putBackMilliseconds));
        _timeProvider.Advance(TimeSpan.FromMilliseconds(waitedMilliseconds));
        Assert.False(sending.IsCompleted, "the end user was sent within the second already answered");

        _timeProvider.Advance(TimeSpan.FromMilliseconds(leftMilliseconds));
        var result = await sending.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);
        Assert.True(result.Model.Prompted![Prompts.Login] <= _timeProvider.GetUtcNow());
    }

    [Fact]
    public async Task PromptLogin_OnAClockStandingStill_IsSentAfterAFewTimers()
    {
        var held = CreateAuthSession(authTime: _timeProvider.GetUtcNow());
        _authSessionService
            .Setup(s => s.GetAvailableAuthSessions())
            .Returns(new[] { held }.ToAsyncEnumerable());

        var sending = _processor.ProcessAsync(SingleIssuer.Tenant, CreateRequest(prompt: [Prompts.Login]));
        for (var timer = 0; timer < 4; timer++)
        {
            Assert.False(sending.IsCompleted);
            _timeProvider.AdjustTime(_timeProvider.GetUtcNow().AddSeconds(-1));
            _timeProvider.Advance(TimeSpan.FromSeconds(1));
        }

        var result = await sending.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);
        Assert.IsType<LoginRequired>(result);
    }

    [Theory]
    [InlineData(Prompts.Login)]
    [InlineData(Prompts.Create)]
    public async Task PromptLoginOrCreate_WithSessionOpenedSincePrompted_Proceeds(string prompt)
    {
        var promptedAt = _timeProvider.GetUtcNow();
        _timeProvider.Advance(TimeSpan.FromMinutes(1));
        var session = CreateAuthSession(authTime: _timeProvider.GetUtcNow());
        var request = CreateRequest(prompt: [prompt], promptedAt: promptedAt);
        _authSessionService
            .Setup(s => s.GetAvailableAuthSessions())
            .Returns(new[] { session }.ToAsyncEnumerable());
        _consentsProvider
            .Setup(p => p.GetUserConsentsAsync(
                TestTenant.Matched,
                It.Is<ValidAuthorizationRequest>(asked =>
                    asked.ClientInfo == request.ClientInfo &&
                    asked.Model.Prompt == request.Model.Prompt &&
                    asked.Model.Prompted!.ContainsKey(Prompts.Login)),
                session))
            .ReturnsAsync(CreateConsents());
        _authorizationCodeService
            .Setup(s => s.GenerateAuthorizationCodeAsync(
                TestTenant.Matched,
                It.IsAny<AuthorizedGrant>(),
                request.ClientInfo.AuthorizationCodeExpiresIn))
            .ReturnsAsync("code");

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.IsType<SuccessfullyAuthenticated>(result);
    }

    [Fact]
    public async Task PromptLogin_WithSessionsOpenedBeforeAndSince_ProceedsWithSessionSince()
    {
        var before = CreateAuthSession(sessionId: "before", authTime: _timeProvider.GetUtcNow());
        _timeProvider.Advance(TimeSpan.FromMinutes(1));
        var promptedAt = _timeProvider.GetUtcNow();
        _timeProvider.Advance(TimeSpan.FromMinutes(1));
        var since = CreateAuthSession(sessionId: "since", authTime: _timeProvider.GetUtcNow());
        var request = CreateRequest(prompt: [Prompts.Login], promptedAt: promptedAt);
        _authSessionService
            .Setup(s => s.GetAvailableAuthSessions())
            .Returns(new[] { before, since }.ToAsyncEnumerable());
        _consentsProvider
            .Setup(p => p.GetUserConsentsAsync(TestTenant.Matched, request, since))
            .ReturnsAsync(CreateConsents());
        _authorizationCodeService
            .Setup(s => s.GenerateAuthorizationCodeAsync(
                TestTenant.Matched,
                It.IsAny<AuthorizedGrant>(),
                request.ClientInfo.AuthorizationCodeExpiresIn))
            .ReturnsAsync("code");

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.Equal(since.SessionId, Assert.IsType<SuccessfullyAuthenticated>(result).SessionId);
    }

    // The moment of authentication is kept to the second, so a finer comparison would send back an end
    // user who logged in at once.
    [Fact]
    public async Task PromptLogin_WithSessionOpenedInSameSecond_Proceeds()
    {
        var second = DateTimeOffset.FromUnixTimeSeconds(_timeProvider.GetUtcNow().ToUnixTimeSeconds());
        var session = CreateAuthSession(authTime: second);
        var request = CreateRequest(prompt: [Prompts.Login], promptedAt: second.AddMilliseconds(500));
        _authSessionService
            .Setup(s => s.GetAvailableAuthSessions())
            .Returns(new[] { session }.ToAsyncEnumerable());
        _consentsProvider
            .Setup(p => p.GetUserConsentsAsync(TestTenant.Matched, request, session))
            .ReturnsAsync(CreateConsents());
        _authorizationCodeService
            .Setup(s => s.GenerateAuthorizationCodeAsync(
                TestTenant.Matched,
                It.IsAny<AuthorizedGrant>(),
                request.ClientInfo.AuthorizationCodeExpiresIn))
            .ReturnsAsync("code");

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.IsType<SuccessfullyAuthenticated>(result);
    }

    [Theory]
    [InlineData(Prompts.Login, typeof(LoginRequired))]
    [InlineData(Prompts.Create, typeof(RegistrationRequired))]
    public async Task PromptLoginOrCreate_WithOnlySessionOpenedBefore_AsksAgain(string prompt, Type expected)
    {
        var session = CreateAuthSession(authTime: _timeProvider.GetUtcNow());
        _timeProvider.Advance(TimeSpan.FromMinutes(1));
        var request = CreateRequest(prompt: [prompt], promptedAt: _timeProvider.GetUtcNow());
        _authSessionService
            .Setup(s => s.GetAvailableAuthSessions())
            .Returns(new[] { session }.ToAsyncEnumerable());

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.IsType(expected, result);
    }

    [Fact]
    public async Task ProcessAsync_WithMultipleSessions_ShouldReturnAccountSelectionRequired()
    {
        var request = CreateRequest();
        var sessions = new[] { CreateAuthSession("s1"), CreateAuthSession("s2"), CreateAuthSession("s3") };

        _authSessionService
            .Setup(s => s.GetAvailableAuthSessions())
            .Returns(sessions.ToAsyncEnumerable());

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        var accountSelection = Assert.IsType<AccountSelectionRequired>(result);
        Assert.Equal(3, accountSelection.Users.Length);
        Assert.Equal(sessions, accountSelection.Users);
    }

    [Fact]
    public async Task ProcessAsync_WithPromptSelectAccount_ShouldReturnAccountSelectionRequired()
    {
        var request = CreateRequest(prompt: [Prompts.SelectAccount]);
        var session = CreateAuthSession();

        _authSessionService
            .Setup(s => s.GetAvailableAuthSessions())
            .Returns(new[] { session }.ToAsyncEnumerable());

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        var accountSelection = Assert.IsType<AccountSelectionRequired>(result);
        Assert.Single(accountSelection.Users);
    }

    [Fact]
    public async Task ProcessAsync_WithMaxAge_ShouldFilterOldSessions()
    {
        var now = _timeProvider.GetUtcNow();
        var maxAge = TimeSpan.FromMinutes(30);
        var request = CreateRequest(maxAge: maxAge);

        var oldSession = CreateAuthSession("old", authTime: now - TimeSpan.FromHours(1));
        var recentSession = CreateAuthSession("recent", authTime: now - TimeSpan.FromMinutes(10));

        _authSessionService
            .Setup(s => s.GetAvailableAuthSessions())
            .Returns(new[] { oldSession, recentSession }.ToAsyncEnumerable());

        var consents = CreateConsents();

        _consentsProvider
            .Setup(p => p.GetUserConsentsAsync(TestTenant.Matched, request, recentSession))
            .ReturnsAsync(consents);

        _authorizationCodeService
            .Setup(s => s.GenerateAuthorizationCodeAsync(
                TestTenant.Matched,
                It.IsAny<AuthorizedGrant>(),
                request.ClientInfo.AuthorizationCodeExpiresIn))
            .ReturnsAsync("code");

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        var success = Assert.IsType<SuccessfullyAuthenticated>(result);
        Assert.NotNull(success.Code);
    }

    [Fact]
    public async Task ProcessAsync_WithAcrValues_ShouldFilterByAcr()
    {
        var request = CreateRequest(acrValues: ["acr:high", "acr:medium"]);

        var lowAcrSession = CreateAuthSession("low", acr: "acr:low");
        var highAcrSession = CreateAuthSession("high", acr: "acr:high");

        _authSessionService
            .Setup(s => s.GetAvailableAuthSessions())
            .Returns(new[] { lowAcrSession, highAcrSession }.ToAsyncEnumerable());

        var consents = CreateConsents();

        _consentsProvider
            .Setup(p => p.GetUserConsentsAsync(TestTenant.Matched, request, highAcrSession))
            .ReturnsAsync(consents);

        _authorizationCodeService
            .Setup(s => s.GenerateAuthorizationCodeAsync(
                TestTenant.Matched,
                It.IsAny<AuthorizedGrant>(),
                request.ClientInfo.AuthorizationCodeExpiresIn))
            .ReturnsAsync("code");

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.IsType<SuccessfullyAuthenticated>(result);
        _consentsProvider.Verify(p => p.GetUserConsentsAsync(TestTenant.Matched, request, highAcrSession), Times.Once);
    }

    [Fact]
    public async Task ProcessAsync_WithPromptNoneAndSingleSession_ShouldSucceed()
    {
        var request = CreateRequest(prompt: [Prompts.None]);
        var session = CreateAuthSession();
        var consents = CreateConsents();

        _authSessionService
            .Setup(s => s.GetAvailableAuthSessions())
            .Returns(new[] { session }.ToAsyncEnumerable());

        _consentsProvider
            .Setup(p => p.GetUserConsentsAsync(TestTenant.Matched, request, session))
            .ReturnsAsync(consents);

        _authorizationCodeService
            .Setup(s => s.GenerateAuthorizationCodeAsync(
                TestTenant.Matched,
                It.IsAny<AuthorizedGrant>(),
                request.ClientInfo.AuthorizationCodeExpiresIn))
            .ReturnsAsync("code");

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.IsType<SuccessfullyAuthenticated>(result);
    }

    [Fact]
    public async Task ProcessAsync_WithMaxAgeExcludingAllSessions_ShouldReturnLoginRequired()
    {
        var now = _timeProvider.GetUtcNow();
        var maxAge = TimeSpan.FromMinutes(30);
        var request = CreateRequest(maxAge: maxAge);

        var oldSession1 = CreateAuthSession("old1", authTime: now - TimeSpan.FromHours(2));
        var oldSession2 = CreateAuthSession("old2", authTime: now - TimeSpan.FromHours(1));

        _authSessionService
            .Setup(s => s.GetAvailableAuthSessions())
            .Returns(new[] { oldSession1, oldSession2 }.ToAsyncEnumerable());

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.IsType<LoginRequired>(result);
    }

    [Fact]
    public async Task ProcessAsync_WithAcrValuesExcludingAllSessions_ShouldReturnLoginRequired()
    {
        var request = CreateRequest(acrValues: ["acr:high", "acr:medium"]);

        var lowAcrSession1 = CreateAuthSession("low1", acr: "acr:low");
        var lowAcrSession2 = CreateAuthSession("low2", acr: "acr:basic");

        _authSessionService
            .Setup(s => s.GetAvailableAuthSessions())
            .Returns(new[] { lowAcrSession1, lowAcrSession2 }.ToAsyncEnumerable());

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.IsType<LoginRequired>(result);
    }
}
