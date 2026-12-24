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
    // The stamp lets the returning request tell a session opened for it from one already there.
    [Theory]
    [InlineData(Prompts.Login)]
    [InlineData(Prompts.Create)]
    public async Task PromptLoginOrCreate_StampsRequestWhenSendingEndUser(string prompt)
    {
        var request = CreateRequest(prompt: prompt);
        _authSessionService
            .Setup(s => s.GetAvailableAuthSessions())
            .Returns(new[] { CreateAuthSession() }.ToAsyncEnumerable());

        var result = await _processor.ProcessAsync(request);

        Assert.Equal(_timeProvider.GetUtcNow(), result.Model.Prompted![prompt]);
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
