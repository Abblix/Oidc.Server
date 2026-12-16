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
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.EndSession.Validation;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.LogoutNotification;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.PairwiseIdentifiers;
using Abblix.Oidc.Server.Features.Storages;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.EndSession.Validation;

// OpenID Connect RP-Initiated Logout 1.0 section 2 decides when the end user is asked before logout
public class ConfirmationValidatorTests
{
    private const string CurrentSubject = "user-b";
    private const string CurrentSessionId = "session-b";
    private const string IssuedConfirmation = "issued-for-the-current-session";
    private const string IssuedForAnotherSession = "issued-for-somebody-else";
    private const string ClientOfAnotherSession = "client-of-another-session";

    // Whole seconds, as a session read back from its cookie holds the time
    private static readonly DateTimeOffset CurrentAuthenticationTime = new(2026, 11, 23, 10, 15, 30, TimeSpan.Zero);

    private readonly Mock<IAuthSessionService> _authSessionService = new(MockBehavior.Strict);
    private readonly Mock<ILogoutConfirmationStore> _confirmationStore = new(MockBehavior.Strict);
    private readonly Mock<ISessionClientRegistry> _sessionClients = new(MockBehavior.Strict);
    private readonly ConfirmationValidator _validator;

    public ConfirmationValidatorTests()
    {
        // These rows exercise public clients (the default subject type), so a converter with no pairwise settings
        // is the production path: it passes a subject through unchanged.
        _validator = new ConfirmationValidator(
            _authSessionService.Object,
            new FixedSubjectTypeConverter(new SubjectTypeConverter()),
            _sessionClients.Object,
            _confirmationStore.Object);

        SignedIn(null);

        // Only the value this session was asked with is an answer; anything else was never issued, belongs to
        // another session, or has been spent.
        _confirmationStore
            .Setup(s => s.RedeemLogoutConfirmationAsync(TestTenant.Matched, It.IsAny<string>(), It.IsAny<string>()))
            .ReturnsAsync(false);
        _confirmationStore
            .Setup(s => s.RedeemLogoutConfirmationAsync(TestTenant.Matched, CurrentSessionId, IssuedConfirmation))
            .ReturnsAsync(true);

        // The request's client signed in to the current session; another session knows only a client of its own
        _sessionClients
            .Setup(s => s.GetClientsAsync(TestTenant.Matched, It.IsAny<string>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync([ClientOfAnotherSession]);
        _sessionClients
            .Setup(s => s.GetClientsAsync(TestTenant.Matched, CurrentSessionId, It.IsAny<CancellationToken>()))
            .ReturnsAsync([ClientOfAnotherSession, TestConstants.DefaultClientId]);
    }

    private void SignedIn(AuthSession? session)
        => _authSessionService.Setup(s => s.AuthenticateAsync()).ReturnsAsync(session);

    private static AuthSession Session(string subject, string sessionId, DateTimeOffset? authenticationTime = null)
        => new(subject, sessionId, authenticationTime ?? CurrentAuthenticationTime, "local");

    private static EndSessionValidationContext CreateContext(
        string? confirmation = null,
        string? idTokenHint = null,
        string? hintSubject = null,
        string? hintSessionId = null,
        DateTimeOffset? hintAuthenticationTime = null,
        string clientId = TestConstants.DefaultClientId)
    {
        var request = new EndSessionRequest
        {
            Confirmation = confirmation,
            IdTokenHint = idTokenHint,
        };

        var context = new EndSessionValidationContext(request)
        {
            ClientInfo = new ClientInfo(clientId),
        };

        if (hintSubject != null || hintSessionId != null || hintAuthenticationTime != null)
        {
            context.IdToken = new JsonWebToken
            {
                Payload =
                {
                    Subject = hintSubject,
                    SessionId = hintSessionId,
                    AuthenticationTime = hintAuthenticationTime,
                },
            };
        }

        return context;
    }

    // A refusal is a separate outcome none of these rows produces, so it is asserted here once
    private async Task<bool> AsksTheEndUserAsync(EndSessionValidationContext context)
    {
        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(error);
        return context.ConfirmationRequired;
    }

    // The confirmation is spent as it is accepted, so the page cannot be submitted twice
    [Fact]
    public async Task ValidateAsync_WithTheIssuedConfirmation_AsksNobodyAndSpendsIt()
    {
        SignedIn(Session(CurrentSubject, CurrentSessionId));

        Assert.False(await AsksTheEndUserAsync(CreateContext(confirmation: IssuedConfirmation)));

        _confirmationStore.Verify(
            s => s.RedeemLogoutConfirmationAsync(TestTenant.Matched, CurrentSessionId, IssuedConfirmation), Times.Once);
    }

    [Fact]
    public async Task ValidateAsync_WithAConfirmationNobodyIssued_AsksTheEndUser()
    {
        SignedIn(Session(CurrentSubject, CurrentSessionId));

        Assert.True(await AsksTheEndUserAsync(CreateContext(confirmation: "made-up")));
    }

    // Stops a confirmation captured in one browser from being replayed against somebody else's session
    [Fact]
    public async Task ValidateAsync_WithAConfirmationIssuedForAnotherSession_AsksTheEndUser()
    {
        SignedIn(Session(CurrentSubject, CurrentSessionId));

        Assert.True(await AsksTheEndUserAsync(CreateContext(confirmation: IssuedForAnotherSession)));
    }

    // RP-Initiated Logout 1.0 section 2 puts the question under SHOULD when the hint names the current session
    [Fact]
    public async Task ValidateAsync_WithHintNamingTheCurrentSession_AsksNobody()
    {
        SignedIn(Session(CurrentSubject, CurrentSessionId));

        Assert.False(await AsksTheEndUserAsync(CreateContext(
            idTokenHint: "id_token_value",
            hintSubject: CurrentSubject,
            hintSessionId: CurrentSessionId)));
    }

    // Without sid a hint belongs to the session when subject, authentication time (in whole seconds) and a client
    // signed in to it match: RP-Initiated Logout 1.0 section 2 accepts a hint whose RP "has a current session"
    [Fact]
    public async Task ValidateAsync_WithHintOfTheCurrentAuthenticationByAClientOfTheSessionAndNoSid_AsksNobody()
    {
        SignedIn(Session(CurrentSubject, CurrentSessionId, CurrentAuthenticationTime.AddMilliseconds(400)));

        Assert.False(await AsksTheEndUserAsync(CreateContext(
            idTokenHint: "id_token_value",
            hintSubject: CurrentSubject,
            hintAuthenticationTime: CurrentAuthenticationTime)));
    }

    // Each condition a hint without sid is held to, broken alone; section 2 then says the OP "MUST ask the
    // End-User"
    [Theory]
    [InlineData("user-a", 0, TestConstants.DefaultClientId)]
    [InlineData(CurrentSubject, 1, TestConstants.DefaultClientId)]
    [InlineData(CurrentSubject, 0, "client-signed-in-elsewhere")]
    [InlineData(CurrentSubject, null, TestConstants.DefaultClientId)]
    public async Task ValidateAsync_WithHintWithoutSidNotShownToBelongToTheSession_AsksTheEndUser(
        string hintSubject, int? secondsBeforeTheSession, string clientId)
    {
        SignedIn(Session(CurrentSubject, CurrentSessionId));

        var context = CreateContext(
            idTokenHint: "id_token_value",
            hintSubject: hintSubject,
            hintAuthenticationTime: CurrentAuthenticationTime.AddSeconds(-secondsBeforeTheSession ?? 0),
            clientId: clientId);

        if (secondsBeforeTheSession == null)
            context.IdToken!.Payload.AuthenticationTime = null;

        Assert.True(await AsksTheEndUserAsync(context));
    }

    // Client records can expire, and then whether the hint's client signed in to the session cannot be decided
    [Fact]
    public async Task ValidateAsync_WithHintWithoutSidAndNoClientsRecorded_AsksTheEndUser()
    {
        SignedIn(Session(CurrentSubject, CurrentSessionId));
        _sessionClients
            .Setup(s => s.GetClientsAsync(TestTenant.Matched, CurrentSessionId, It.IsAny<CancellationToken>()))
            .ReturnsAsync([]);

        Assert.True(await AsksTheEndUserAsync(CreateContext(
            idTokenHint: "id_token_value",
            hintSubject: CurrentSubject,
            hintAuthenticationTime: CurrentAuthenticationTime)));
    }

    // RP-Initiated Logout 1.0 section 2: the OP "MUST ask the End-User this question" when the ID Token does not
    // belong to the logged-in End-User, or any old ID token could sign out whoever is there now
    [Fact]
    public async Task ValidateAsync_WithHintNamingAnotherSubject_AsksTheEndUser()
    {
        SignedIn(Session(CurrentSubject, CurrentSessionId));

        Assert.True(await AsksTheEndUserAsync(CreateContext(
            idTokenHint: "id_token_value",
            hintSubject: "user-a",
            hintSessionId: CurrentSessionId)));
    }

    // The same person can hold an ID token from a session since replaced
    [Fact]
    public async Task ValidateAsync_WithHintNamingAnotherSession_AsksTheEndUser()
    {
        SignedIn(Session(CurrentSubject, CurrentSessionId));

        Assert.True(await AsksTheEndUserAsync(CreateContext(
            idTokenHint: "id_token_value",
            hintSubject: CurrentSubject,
            hintSessionId: "session-a",
            hintAuthenticationTime: CurrentAuthenticationTime)));
    }

    [Fact]
    public async Task ValidateAsync_WithNobodySignedIn_AsksNobody()
    {
        Assert.False(await AsksTheEndUserAsync(CreateContext(
            idTokenHint: "id_token_value",
            hintSubject: "user-a")));

        _confirmationStore.Verify(
            s => s.RedeemLogoutConfirmationAsync(It.IsAny<TenantDefinition>(), It.IsAny<string>(), It.IsAny<string>()), Times.Never);
    }

    [Fact]
    public async Task ValidateAsync_WithNeitherAnswerNorHint_AsksTheEndUser()
    {
        SignedIn(Session(CurrentSubject, CurrentSessionId));

        Assert.True(await AsksTheEndUserAsync(CreateContext()));
    }

    // A hint that did not parse leaves nothing to compare, whatever text the request carried
    [Theory]
    [InlineData("")]
    [InlineData("not-a-token")]
    public async Task ValidateAsync_WithAHintThatNamesNothing_AsksTheEndUser(string idTokenHint)
    {
        SignedIn(Session(CurrentSubject, CurrentSessionId));

        Assert.True(await AsksTheEndUserAsync(CreateContext(idTokenHint: idTokenHint)));
    }

    // A pairwise client never sees the session's subject, so the comparison uses that client's pseudonym, the one
    // of the tenant the request is served at
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ValidateAsync_WithPairwiseClient_ComparesTheSubjectThatClientSees(bool hintCarriesThePseudonym)
    {
        var converter = new SubjectTypeConverter(
            new PairwiseSubjectSettings { Salt = Convert.ToBase64String(new byte[32]) });

        var client = new ClientInfo(TestConstants.DefaultClientId)
        {
            SubjectType = SubjectTypes.Pairwise,
            SectorIdentifier = "client.example.com",
        };

        var pseudonym = converter.Convert(CurrentSubject, client);
        var subjects = new Mock<ISubjectTypeConverter>();
        subjects.Setup(s => s.Convert(TestTenant.Matched, CurrentSubject, client)).Returns(pseudonym);

        var validator = new ConfirmationValidator(
            _authSessionService.Object, subjects.Object, _sessionClients.Object, _confirmationStore.Object);

        SignedIn(Session(CurrentSubject, CurrentSessionId));

        Assert.NotEqual(CurrentSubject, pseudonym);

        var context = CreateContext(
            idTokenHint: "id_token_value",
            hintSubject: hintCarriesThePseudonym ? pseudonym : CurrentSubject,
            hintSessionId: CurrentSessionId);
        context.ClientInfo = client;

        var error = await validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(error);
        Assert.Equal(!hintCarriesThePseudonym, context.ConfirmationRequired);
    }
}
