// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Features.UserAuthentication;

namespace Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;

// One host has to hold first one session and then two: signing keys are generated per host, so an id_token_hint
// minted on one host does not verify on another.
public sealed class MutableAuthSessionService(TimeProvider clock) : IAuthSessionService
{
    private AuthSession[] _sessions = [];

    public void SignedInAs(params string[] subjects) =>
        _sessions = [..subjects.Select(subject => Session(subject, null))];

    public void SignedIn(params AuthSession[] sessions) => _sessions = sessions;

    // A null Acr stands for a host that records no authentication level.
    public void SignedInAtLevel(params (string Subject, string? Acr)[] sessions) =>
        _sessions = [..sessions.Select(session => Session(session.Subject, session.Acr))];

    private AuthSession Session(string subject, string? acr) => new(
        Subject: subject,
        SessionId: $"session-{subject}",
        AuthenticationTime: clock.GetUtcNow(),
        IdentityProvider: "e2e-test")
    {
        AuthContextClassRef = acr,
    };

    public async IAsyncEnumerable<AuthSession> GetAvailableAuthSessions()
    {
        foreach (var session in _sessions)
            yield return session;

        await Task.CompletedTask;
    }

    // Only reached once a request is narrowed to one candidate, so which session it returns decides nothing.
    public Task<AuthSession?> AuthenticateAsync() =>
        Task.FromResult(_sessions.Length > 0 ? _sessions[0] : null);

    public Task<AuthSessionSignInResult> SignInAsync(AuthSession authSession)
        => Task.FromResult(new AuthSessionSignInResult(authSession, []));

    public Task SignOutAsync()
    {
        _sessions = [];
        return Task.CompletedTask;
    }
}
