// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Authorization.Validation;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Tokens.Validation;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Abblix.Utils;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Authorization.Validation;

// The parser decides whether the hint is an ID token of this server; the audience check and the recorded
// subject, which the session filter compares against, belong to this endpoint.
public class IdTokenHintValidatorTests
{
    private const string Hint = "hint.jwt";
    private const string Subject = "user_42";

    private readonly Mock<IIdTokenHintParser> _hintParser = new(MockBehavior.Strict);
    private readonly IdTokenHintValidator _validator;

    public IdTokenHintValidatorTests()
    {
        _validator = new IdTokenHintValidator(_hintParser.Object);
    }

    private static AuthorizationValidationContext Context(string? hint = Hint) => new(
        new AuthorizationRequest
        {
            ClientId = TestConstants.DefaultClientId,
            ResponseType = [ResponseTypes.Code],
            RedirectUri = TestConstants.DefaultRedirectUri,
            Scope = [Scopes.OpenId],
            IdTokenHint = hint,
        })
    {
        Clients = Mock.Of<IClientInfoProvider>(),
        ClientInfo = new ClientInfo(TestConstants.DefaultClientId),
        ResponseMode = ResponseModes.Query,
    };

    private void SetupParsed(string? subject = Subject, string? audience = TestConstants.DefaultClientId)
    {
        var token = new JsonWebToken { Payload = { Subject = subject } };
        if (audience is not null)
            token.Payload.Audiences = [audience];

        Result<JsonWebToken, string> parsed = token;
        _hintParser.Setup(p => p.ParseAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), Hint)).ReturnsAsync(parsed);
    }

    // FAPI 2.0 section 5.4.1 covers JWTs "when creating or processing", so the hint is validated under
    // the profile of the client sending it.
    [Fact]
    public async Task TheHint_IsValidatedForTheRequestingClient()
    {
        var context = Context();
        SetupParsed();

        await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        _hintParser.Verify(p => p.ParseAsync(TestTenant.Matched, context.ClientInfo, Hint), Times.Once);
    }

    [Fact]
    public async Task AnIdTokenForThisClient_RecordsItsSubject()
    {
        var context = Context();
        SetupParsed();

        Assert.Null(await _validator.ValidateAsync(SingleIssuer.Tenant, context));
        Assert.Equal(Subject, context.IdTokenHintSubject);
    }

    // The strict mock has no setup here, so consulting the parser would throw.
    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public async Task ARequestWithoutAHint_RecordsNothing(string? hint)
    {
        var context = Context(hint);

        Assert.Null(await _validator.ValidateAsync(SingleIssuer.Tenant, context));
        Assert.Null(context.IdTokenHintSubject);
    }

    [Fact]
    public async Task AHintTheParserRefuses_IsAnInvalidRequest()
    {
        var context = Context();
        Result<JsonWebToken, string> refused = "The id token hint is not an ID Token";
        _hintParser.Setup(p => p.ParseAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), Hint)).ReturnsAsync(refused);

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(error);
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
        Assert.Equal("The id token hint is not an ID Token", error.ErrorDescription);
        Assert.Null(context.IdTokenHintSubject);
    }

    // OpenID Connect Core 1.0 section 3.1.2.1: the server "need not be listed as an audience" of an id_token_hint,
    // so the parser skips the audience; this check stops one client naming another's session.
    [Theory]
    [InlineData("another-client")]
    [InlineData(null)]
    public async Task AHintNotAddressedToThisClient_IsRefused(string? audience)
    {
        var context = Context();
        SetupParsed(audience: audience);

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(error);
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
        Assert.Null(context.IdTokenHintSubject);
    }

    // A JARM response JWT is untyped and carries this client's audience and an expiry, so only the
    // missing subject stops it.
    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public async Task ATokenWithNoSubject_IsRefused(string? subject)
    {
        var context = Context();
        SetupParsed(subject: subject);

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(error);
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
        Assert.Null(context.IdTokenHintSubject);
    }
}
