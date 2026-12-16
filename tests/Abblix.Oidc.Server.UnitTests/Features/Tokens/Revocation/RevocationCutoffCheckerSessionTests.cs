// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Threading;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.PairwiseIdentifiers;
using Abblix.Oidc.Server.Features.Storages;
using Abblix.Oidc.Server.Features.Tokens.Revocation;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Moq;
using Xunit;
using Abblix.Oidc.Server.Features.MultiTenancy;

namespace Abblix.Oidc.Server.UnitTests.Features.Tokens.Revocation;

// Without the session half, a session the revocation never touched mints new tokens that clear the cutoff.
public class RevocationCutoffCheckerSessionTests
{
    private const string Subject = "user_42";
    private const string SessionId = "session_7";
    private const string ClientId = "client_9";

    private static readonly DateTimeOffset AuthenticatedAt = new(2024, 1, 15, 11, 0, 0, TimeSpan.Zero);

    private readonly Mock<IRevocationCutoffRegistry> _cutoffs = new(MockBehavior.Strict);
    private readonly Mock<IClientInfoProvider> _clients = new(MockBehavior.Strict);

    public RevocationCutoffCheckerSessionTests()
    {
        _cutoffs
            .Setup(c => c.GetCutoffAsync(
                TestTenant.Matched, It.IsAny<RevocationScope>(), It.IsAny<string>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync((DateTimeOffset?)null);
    }

    // A null skew takes the shipped default, so a change to that default shows here.
    private IRevocationCutoffChecker Checker(TimeSpan? skew = null)
    {
        return new RevocationCutoffChecker(
            NullLogger<RevocationCutoffChecker>.Instance,
            _cutoffs.Object,
            Options.Create(skew is { } configured
                ? new OidcOptions { ReplicaClockSkew = configured }
                : new OidcOptions()),
            new FixedSubjectTypeConverter(new SubjectTypeConverter()));
    }

    private void SetupCutoff(RevocationScope scope, string principal, DateTimeOffset cutoff)
        => _cutoffs
            .Setup(c => c.GetCutoffAsync(TestTenant.Matched, scope, principal, It.IsAny<CancellationToken>()))
            .ReturnsAsync(cutoff);

    private static AuthSession Session(DateTimeOffset? authenticatedAt = null)
        => new(Subject, SessionId, authenticatedAt ?? AuthenticatedAt, "local");

    [Fact]
    public async Task WithNoCutoffRecorded_TheSessionIsUsable()
    {
        var refused = await Checker().IsSessionRefusedAsync(SingleIssuer.Tenant, Session());

        Assert.False(refused);
    }

    [Fact]
    public async Task WhenTheSubjectWasRevokedAfterTheSignIn_TheSessionIsRefused()
    {
        SetupCutoff(RevocationScope.Subject, Subject, AuthenticatedAt.AddMinutes(1));

        var refused = await Checker().IsSessionRefusedAsync(SingleIssuer.Tenant, Session());

        Assert.True(refused);
    }

    [Fact]
    public async Task WhenTheSessionItselfWasRevoked_TheSessionIsRefused()
    {
        SetupCutoff(RevocationScope.Session, SessionId, AuthenticatedAt.AddMinutes(1));

        var refused = await Checker().IsSessionRefusedAsync(SingleIssuer.Tenant, Session());

        Assert.True(refused);
    }

    // The session serves the end user's other clients too.
    [Fact]
    public async Task WhenTheSubjectWasRevokedAtOneClient_TheSessionIsUsable()
    {
        SetupCutoff(
            RevocationScope.ClientSubject, PrincipalOf(RevocationScope.ClientSubject), AuthenticatedAt.AddMinutes(1));

        var refused = await Checker().IsSessionRefusedAsync(SingleIssuer.Tenant, Session());

        Assert.False(refused);
    }

    [Theory]
    [InlineData(RevocationScope.Subject)]
    [InlineData(RevocationScope.Session)]
    public async Task WhenTheCutoffPredatesTheSignIn_TheSessionIsUsable(RevocationScope scope)
    {
        SetupCutoff(scope, PrincipalOf(scope), AuthenticatedAt.AddHours(-1));

        var refused = await Checker().IsSessionRefusedAsync(SingleIssuer.Tenant, Session());

        Assert.False(refused);
    }

    // No clock tolerance here: it would refuse the fresh sign-in the user answers the refusal with,
    // and the retry lands in the same window, a lockout loop.
    [Theory]
    [InlineData(1)]
    [InlineData(30)]
    public async Task WhenTheSignInFollowsACutoff_TheSessionIsUsableHoweverRecently(int secondsAfter)
    {
        SetupCutoff(RevocationScope.Subject, Subject, AuthenticatedAt.AddSeconds(-secondsAfter));

        var refused = await Checker(TimeSpan.FromMinutes(1)).IsSessionRefusedAsync(SingleIssuer.Tenant, Session());

        Assert.False(refused);
    }

    [Theory]
    [InlineData(0, false)]
    [InlineData(1, true)]
    public async Task AtTheBoundary_OneTickDecidesIt(int ticksTheCutoffFollowsBy, bool expected)
    {
        // Not before the cutoff, so not caught: the strict comparison matches the token side.
        var cutoff = AuthenticatedAt.AddTicks(ticksTheCutoffFollowsBy);
        SetupCutoff(RevocationScope.Subject, Subject, cutoff);

        var refused = await Checker().IsSessionRefusedAsync(SingleIssuer.Tenant, Session());

        Assert.Equal(expected, refused);
    }

    [Fact]
    public async Task WhenTheSignInFollowsASessionCutoff_TheSessionIsUsable()
    {
        SetupCutoff(RevocationScope.Session, SessionId, AuthenticatedAt.AddSeconds(-1));

        var refused = await Checker(TimeSpan.FromMinutes(1)).IsSessionRefusedAsync(SingleIssuer.Tenant, Session());

        Assert.False(refused);
    }

    // The scope is the only handle the log line carries, so which arm answers is observable.
    [Fact]
    public async Task WhenBothScopesCarryACutoff_TheSessionScopeAnswers()
    {
        SetupCutoff(RevocationScope.Subject, Subject, AuthenticatedAt.AddMinutes(1));
        SetupCutoff(RevocationScope.Session, SessionId, AuthenticatedAt.AddMinutes(1));

        var refused = await Checker().IsSessionRefusedAsync(SingleIssuer.Tenant, Session());

        Assert.True(refused);

        // The subject scope is never reached, which is what says the session arm answered first.
        _cutoffs.Verify(
            c => c.GetCutoffAsync(It.IsAny<TenantDefinition>(), RevocationScope.Subject, Subject, It.IsAny<CancellationToken>()),
            Times.Never);
    }

    // Both are declared non-nullable, but an absent protobuf field deserializes to an empty string.
    [Theory]
    [InlineData("", SessionId)]
    [InlineData(Subject, "")]
    public async Task WhenTheSessionNamesNoPrincipal_TheOtherScopeStillDecides(string subject, string sessionId)
    {
        SetupCutoff(RevocationScope.Subject, Subject, AuthenticatedAt.AddMinutes(1));
        SetupCutoff(RevocationScope.Session, SessionId, AuthenticatedAt.AddMinutes(1));

        var session = new AuthSession(subject, sessionId, AuthenticatedAt, "local");

        Assert.True(await Checker().IsSessionRefusedAsync(SingleIssuer.Tenant, session));
    }

    [Theory]
    [InlineData(RevocationScope.Subject, "", SessionId)]
    [InlineData(RevocationScope.Session, Subject, "")]
    public async Task WhenTheSessionNamesNoPrincipalAndOnlyThatScopeCarriesACutoff_ItIsUsable(
        RevocationScope scope, string subject, string sessionId)
    {
        // The cutoff is recorded against the principal this session does not name, so the arm that would
        // have refused has nothing to look up and the other arm has no cutoff to find.
        SetupCutoff(scope, PrincipalOf(scope), AuthenticatedAt.AddMinutes(1));

        var session = new AuthSession(subject, sessionId, AuthenticatedAt, "local");

        Assert.False(await Checker().IsSessionRefusedAsync(SingleIssuer.Tenant, session));
    }

    [Fact]
    public async Task AnotherSubjectsRevocation_LeavesTheSessionAlone()
    {
        const string somebodyElse = "somebody-else";
        SetupCutoff(RevocationScope.Subject, somebodyElse, AuthenticatedAt.AddMinutes(1));

        var refused = await Checker().IsSessionRefusedAsync(SingleIssuer.Tenant, Session());

        Assert.False(refused);

        // The mock matches exact arguments, so a cutoff planted under another principal proves nothing
        // unless this session's own principal was asked about.
        _cutoffs.Verify(
            c => c.GetCutoffAsync(TestTenant.Matched, RevocationScope.Subject, Subject, It.IsAny<CancellationToken>()),
            Times.Once);
        _cutoffs.Verify(
            c => c.GetCutoffAsync(It.IsAny<TenantDefinition>(), RevocationScope.Subject, somebodyElse, It.IsAny<CancellationToken>()),
            Times.Never);
    }

    [Fact]
    public async Task TheClientStoreIsNotConsulted()
    {
        SetupCutoff(RevocationScope.Subject, Subject, AuthenticatedAt.AddMinutes(1));

        await Checker().IsSessionRefusedAsync(SingleIssuer.Tenant, Session());

        _clients.Verify(p => p.FindClientAsync(It.IsAny<TenantDefinition>(), It.IsAny<string>()), Times.Never);
    }

    private static string PrincipalOf(RevocationScope scope) => scope switch
    {
        RevocationScope.Subject => Subject,
        RevocationScope.Session => SessionId,
        RevocationScope.ClientSubject => RevocationPrincipal.ClientSubject(ClientId, Subject),
        _ => throw new ArgumentOutOfRangeException(nameof(scope), scope, "A revocation scope without a principal."),
    };
}
