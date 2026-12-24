// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Endpoints.EndSession.Validation;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.PairwiseIdentifiers;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Model;
using Microsoft.Extensions.Options;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.EndSession.Validation;

/// <summary>
/// Unit tests for <see cref="ConfirmationValidator"/>: when the end user has to be asked about a logout
/// (OpenID Connect RP-Initiated Logout 1.0 section 2).
/// </summary>
public class ConfirmationValidatorTests
{
    private const string Subject = "subject-1";
    private const string Pseudonym = "pseudonym-of-subject-1";
    private const string SessionId = "session-1";

    private readonly Mock<IAuthSessionService> _authSessionService = new();
    private readonly Mock<ISubjectTypeConverter> _subjectTypeConverter = new();
    private readonly Mock<IRequestInfoProvider> _requestInfoProvider = new();
    private readonly OidcOptions _options = new();

    public ConfirmationValidatorTests()
    {
        SignedInto(new AuthSession(Subject, SessionId, DateTimeOffset.UnixEpoch, "local"));
        _subjectTypeConverter
            .Setup(c => c.Convert(Subject, It.IsAny<ClientInfo>()))
            .Returns((string _, ClientInfo client) => client.SubjectType == SubjectTypes.Pairwise ? Pseudonym : Subject);
    }

    private void SignedInto(AuthSession? session)
        => _authSessionService.Setup(s => s.AuthenticateAsync()).ReturnsAsync(session);

    private async Task<string?> AskAsync(EndSessionValidationContext context)
    {
        var validator = new ConfirmationValidator(
            _authSessionService.Object,
            _subjectTypeConverter.Object,
            _requestInfoProvider.Object,
            Options.Create(_options));

        return (await validator.ValidateAsync(context))?.Error;
    }

    private static EndSessionValidationContext Hinting(
        string? subject, string? sessionId, string subjectType = SubjectTypes.Public)
        => new(new EndSessionRequest { IdTokenHint = "id_token_value" })
        {
            ClientInfo = new ClientInfo("client") { SubjectType = subjectType },
            IdToken = new JsonWebToken { Payload = { Subject = subject, SessionId = sessionId } },
        };

    private static EndSessionValidationContext Answering(bool? confirmed)
        => new(new EndSessionRequest { Confirmed = confirmed });

    [Theory]
    [InlineData(Subject, SubjectTypes.Public)]
    [InlineData(Pseudonym, SubjectTypes.Pairwise)]
    public async Task AHintOfTheCurrentSession_AsksNothing(string subject, string subjectType)
        => Assert.Null(await AskAsync(Hinting(subject, SessionId, subjectType)));

    [Theory]
    [InlineData("subject-2", SessionId, SubjectTypes.Public)]
    [InlineData(Subject, "session-2", SubjectTypes.Public)]
    [InlineData(Subject, "SESSION-1", SubjectTypes.Public)]
    [InlineData(Subject, SessionId, SubjectTypes.Pairwise)]
    [InlineData(Subject, null, SubjectTypes.Public)]
    [InlineData(null, SessionId, SubjectTypes.Public)]
    public async Task AHintOfAnotherSession_AsksTheEndUser(string? subject, string? sessionId, string subjectType)
        => Assert.Equal(ErrorCodes.ConfirmationRequired, await AskAsync(Hinting(subject, sessionId, subjectType)));

    [Fact]
    public async Task AHintWithoutAResolvedClient_AsksTheEndUser()
    {
        var context = Hinting(Subject, SessionId);
        context.ClientInfo = null;

        Assert.Equal(ErrorCodes.ConfirmationRequired, await AskAsync(context));
    }

    [Fact]
    public async Task AHintThatDidNotParse_AsksTheEndUser()
    {
        var context = Hinting(Subject, SessionId);
        context.IdToken = null;

        Assert.Equal(ErrorCodes.ConfirmationRequired, await AskAsync(context));
    }

    [Theory]
    [InlineData(true, null)]
    [InlineData(false, ErrorCodes.ConfirmationRequired)]
    [InlineData(null, ErrorCodes.ConfirmationRequired)]
    public async Task WithoutAHint_TheEndUsersAnswerDecides(bool? confirmed, string? expected)
        => Assert.Equal(expected, await AskAsync(Answering(confirmed)));

    [Fact]
    public async Task WithoutASession_NothingIsAsked()
    {
        SignedInto(null);

        Assert.Null(await AskAsync(Answering(null)));
        Assert.Null(await AskAsync(Hinting("subject-2", "session-2")));
    }

    [Theory]
    [InlineData(false, "GET", null)]
    [InlineData(true, "GET", ErrorCodes.ConfirmationRequired)]
    [InlineData(true, "POST", null)]
    public async Task TheAnswer_IsTakenFromAPostWhereTheHostRequiresOne(
        bool requirePost, string method, string? expected)
    {
        _options.RequirePostForLogoutConfirmation = requirePost;
        _requestInfoProvider.SetupGet(p => p.RequestMethod).Returns(method);

        Assert.Equal(expected, await AskAsync(Answering(true)));
    }

    /// <summary>
    /// A host building the validator without the session service gets the end user asked, whatever hint is sent.
    /// </summary>
    [Fact]
    public async Task WithoutTheSessionService_AHintAsksTheEndUser()
    {
        var validator = new ConfirmationValidator();

        var error = await validator.ValidateAsync(Hinting(Subject, SessionId));
        Assert.Equal(ErrorCodes.ConfirmationRequired, error?.Error);
        Assert.Null(await validator.ValidateAsync(Answering(true)));
    }
}
