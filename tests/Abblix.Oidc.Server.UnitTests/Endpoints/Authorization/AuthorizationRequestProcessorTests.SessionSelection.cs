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

        var sending = _processor.ProcessAsync(CreateRequest(prompt: prompt));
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

        var sending = _processor.ProcessAsync(CreateRequest(prompt: Prompts.Login));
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

        var sending = _processor.ProcessAsync(CreateRequest(prompt: Prompts.Login));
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
        var request = CreateRequest(prompt: prompt, promptedAt: promptedAt);
        _authSessionService
            .Setup(s => s.GetAvailableAuthSessions())
            .Returns(new[] { session }.ToAsyncEnumerable());
        _consentsProvider
            .Setup(p => p.GetUserConsentsAsync(
                It.Is<ValidAuthorizationRequest>(asked =>
                    asked.ClientInfo == request.ClientInfo &&
                    asked.Model.Prompt == request.Model.Prompt &&
                    asked.Model.Prompted!.ContainsKey(Prompts.Login)),
                session))
            .ReturnsAsync(CreateConsents());
        _authSessionService.Setup(s => s.SignInAsync(It.IsAny<AuthSession>())).Returns(Task.CompletedTask);
        _authorizationCodeService
            .Setup(s => s.GenerateAuthorizationCodeAsync(
                It.IsAny<AuthorizedGrant>(),
                request.ClientInfo.AuthorizationCodeExpiresIn))
            .ReturnsAsync("code");

        var result = await _processor.ProcessAsync(request);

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
        var request = CreateRequest(prompt: Prompts.Login, promptedAt: promptedAt);
        _authSessionService
            .Setup(s => s.GetAvailableAuthSessions())
            .Returns(new[] { before, since }.ToAsyncEnumerable());
        _consentsProvider
            .Setup(p => p.GetUserConsentsAsync(request, since))
            .ReturnsAsync(CreateConsents());
        _authSessionService.Setup(s => s.SignInAsync(It.IsAny<AuthSession>())).Returns(Task.CompletedTask);
        _authorizationCodeService
            .Setup(s => s.GenerateAuthorizationCodeAsync(
                It.IsAny<AuthorizedGrant>(),
                request.ClientInfo.AuthorizationCodeExpiresIn))
            .ReturnsAsync("code");

        var result = await _processor.ProcessAsync(request);

        Assert.Equal(since.SessionId, Assert.IsType<SuccessfullyAuthenticated>(result).SessionId);
    }

    // The moment of authentication is kept to the second, so a finer comparison would send back an end
    // user who logged in at once.
    [Fact]
    public async Task PromptLogin_WithSessionOpenedInSameSecond_Proceeds()
    {
        var second = DateTimeOffset.FromUnixTimeSeconds(_timeProvider.GetUtcNow().ToUnixTimeSeconds());
        var session = CreateAuthSession(authTime: second);
        var request = CreateRequest(prompt: Prompts.Login, promptedAt: second.AddMilliseconds(500));
        _authSessionService
            .Setup(s => s.GetAvailableAuthSessions())
            .Returns(new[] { session }.ToAsyncEnumerable());
        _consentsProvider
            .Setup(p => p.GetUserConsentsAsync(request, session))
            .ReturnsAsync(CreateConsents());
        _authSessionService.Setup(s => s.SignInAsync(It.IsAny<AuthSession>())).Returns(Task.CompletedTask);
        _authorizationCodeService
            .Setup(s => s.GenerateAuthorizationCodeAsync(
                It.IsAny<AuthorizedGrant>(),
                request.ClientInfo.AuthorizationCodeExpiresIn))
            .ReturnsAsync("code");

        var result = await _processor.ProcessAsync(request);

        Assert.IsType<SuccessfullyAuthenticated>(result);
    }

    [Theory]
    [InlineData(Prompts.Login, typeof(LoginRequired))]
    [InlineData(Prompts.Create, typeof(RegistrationRequired))]
    public async Task PromptLoginOrCreate_WithOnlySessionOpenedBefore_AsksAgain(string prompt, Type expected)
    {
        var session = CreateAuthSession(authTime: _timeProvider.GetUtcNow());
        _timeProvider.Advance(TimeSpan.FromMinutes(1));
        var request = CreateRequest(prompt: prompt, promptedAt: _timeProvider.GetUtcNow());
        _authSessionService
            .Setup(s => s.GetAvailableAuthSessions())
            .Returns(new[] { session }.ToAsyncEnumerable());

        var result = await _processor.ProcessAsync(request);

        Assert.IsType(expected, result);
    }
}
