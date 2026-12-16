// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Features.ClientInformation;
using System;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.EndSession.Validation;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.Tokens.Validation;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.EndSession.Validation;

public class IdTokenHintValidatorTests
{
    private readonly Mock<IAuthServiceJwtValidator> _jwtValidator;
    private readonly IdTokenHintValidator _validator;

    public IdTokenHintValidatorTests()
    {
        _jwtValidator = new Mock<IAuthServiceJwtValidator>(MockBehavior.Strict);

        // The real parser over the same mocked validator, not a stub of it: what a hint has to survive
        // before this validator sees it is shared code, and these cases were written to drive it.
        _validator = new IdTokenHintValidator(
            new IdTokenHintParser(_jwtValidator.Object, Mock.Of<IClientInfoProvider>()));
    }

    private static EndSessionValidationContext CreateContext(
        string? idTokenHint = "id_token_hint_value",
        string? clientId = TestConstants.DefaultClientId)
    {
        var request = new EndSessionRequest
        {
            IdTokenHint = idTokenHint,
            ClientId = clientId,
        };
        return new EndSessionValidationContext(request);
    }

    // A fixed instant, so every token here is long expired, as a hint normally is: it names a session already ended
    private static readonly DateTimeOffset Issued = DateTimeOffset.FromUnixTimeSeconds(1754040000);

    private static JsonWebToken CreateValidIdToken(params string[] audiences)
    {
        // An ID token carries no typ, so the validator tells it from an untyped sibling by its lifetime: OpenID Connect
        // Core 1.0 section 2 makes exp REQUIRED
        var token = new JsonWebToken();
        token.Payload.Audiences = audiences;
        token.Payload.IssuedAt = Issued;
        token.Payload.ExpiresAt = Issued + TimeSpan.FromMinutes(5);
        return token;
    }

    [Fact]
    public async Task ValidateAsync_WithValidIdTokenAndMatchingClientId_ShouldSucceed()
    {
        var context = CreateContext("valid_id_token");
        var idToken = CreateValidIdToken(TestConstants.DefaultClientId);

        _jwtValidator
            .Setup(v => v.ValidateAsync(
                TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), "valid_id_token",
                It.IsAny<TokenTypePolicy>(), It.Is<ValidationOptions>(o => (o & ValidationOptions.ValidateLifetime) == 0)))
            .ReturnsAsync(idToken);

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(error);
        Assert.Same(idToken, context.IdToken);
    }

    [Fact]
    public async Task ValidateAsync_WithoutClientId_ShouldExtractFromIdToken()
    {
        var context = CreateContext("valid_id_token", clientId: null);
        var idToken = CreateValidIdToken("client_456");

        _jwtValidator
            .Setup(v => v.ValidateAsync(
                TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), "valid_id_token",
                It.IsAny<TokenTypePolicy>(), It.Is<ValidationOptions>(o => (o & ValidationOptions.ValidateLifetime) == 0)))
            .ReturnsAsync(idToken);

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(error);
        Assert.Equal("client_456", context.ClientId);
        Assert.Same(idToken, context.IdToken);
    }

    [Fact]
    public async Task ValidateAsync_WithMultipleAudiencesAndNoClientId_ShouldReturnError()
    {
        var context = CreateContext("valid_id_token", clientId: null);
        var idToken = CreateValidIdToken("client_1", "client_2");

        _jwtValidator
            .Setup(v => v.ValidateAsync(
                TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), "valid_id_token",
                It.IsAny<TokenTypePolicy>(), It.Is<ValidationOptions>(o => (o & ValidationOptions.ValidateLifetime) == 0)))
            .ReturnsAsync(idToken);

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(error);
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
        Assert.Contains("multiple values", error.ErrorDescription);
    }

    [Fact]
    public async Task ValidateAsync_WithNoAudienceAndNoClientId_ShouldReturnError()
    {
        var context = CreateContext("valid_id_token", clientId: null);
        var idToken = CreateValidIdToken();

        _jwtValidator
            .Setup(v => v.ValidateAsync(
                TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), "valid_id_token",
                It.IsAny<TokenTypePolicy>(), It.Is<ValidationOptions>(o => (o & ValidationOptions.ValidateLifetime) == 0)))
            .ReturnsAsync(idToken);

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(error);
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
        Assert.Contains("missing", error.ErrorDescription);
    }

    // RFC 8725 section 3.12: a token of another of this server's classes, such as a stolen access token, is no hint
    // even when its audience matches the client
    [Fact]
    public async Task ValidateAsync_WithNonIdTokenType_ShouldReturnError()
    {
        var context = CreateContext("access_token_as_hint");

        _jwtValidator
            .Setup(v => v.ValidateAsync(
                TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), "access_token_as_hint",
                TokenTypesArg.Is(JwtTypes.IdTokens),
                It.Is<ValidationOptions>(o => (o & ValidationOptions.ValidateLifetime) == 0)))
            .ReturnsAsync(new JwtValidationError(JwtError.InvalidTokenType, "an access token"));

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(error);
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
    }

    [Fact]
    public async Task ValidateAsync_WithMismatchedClientId_ShouldReturnError()
    {
        var context = CreateContext("valid_id_token");
        var idToken = CreateValidIdToken("different_client");

        _jwtValidator
            .Setup(v => v.ValidateAsync(
                TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), "valid_id_token",
                It.IsAny<TokenTypePolicy>(), It.Is<ValidationOptions>(o => (o & ValidationOptions.ValidateLifetime) == 0)))
            .ReturnsAsync(idToken);

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(error);
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
        Assert.Contains("other than specified", error.ErrorDescription);
    }

    [Fact]
    public async Task ValidateAsync_WithInvalidIdToken_ShouldReturnError()
    {
        var context = CreateContext("invalid_id_token");
        var validationError = new JwtValidationError(JwtError.InvalidToken, "Token is malformed");

        _jwtValidator
            .Setup(v => v.ValidateAsync(
                TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), "invalid_id_token",
                It.IsAny<TokenTypePolicy>(), It.Is<ValidationOptions>(o => (o & ValidationOptions.ValidateLifetime) == 0)))
            .ReturnsAsync(validationError);

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(error);
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
        Assert.Contains("invalid token", error.ErrorDescription);
    }

    [Fact]
    public async Task ValidateAsync_WithoutIdTokenHint_ShouldSucceed()
    {
        var context = CreateContext(idTokenHint: null);

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(error);
        Assert.Null(context.IdToken);
    }

    [Fact]
    public async Task ValidateAsync_WithEmptyIdTokenHint_ShouldSucceed()
    {
        var context = CreateContext(idTokenHint: "");

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(error);
        Assert.Null(context.IdToken);
    }

    [Fact]
    public async Task ValidateAsync_ShouldValidateWithoutLifetimeCheck()
    {
        var context = CreateContext("id_token");
        var idToken = CreateValidIdToken(TestConstants.DefaultClientId);

        ValidationOptions? capturedOptions = null;
        _jwtValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), "id_token", It.IsAny<TokenTypePolicy>(), It.IsAny<ValidationOptions>()))
            .Callback(new System.Action<TenantDefinition, ClientInfo?, IClientInfoProvider, string, TokenTypePolicy, ValidationOptions>((_, _, _, _, _, options) => capturedOptions = options))
            .ReturnsAsync(idToken);

        await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(capturedOptions);
        Assert.False((capturedOptions.Value & ValidationOptions.ValidateLifetime) == ValidationOptions.ValidateLifetime);
    }

    [Fact]
    public async Task ValidateAsync_OnSuccess_ShouldSetIdTokenInContext()
    {
        var context = CreateContext("id_token");
        var idToken = CreateValidIdToken(TestConstants.DefaultClientId);

        _jwtValidator
            .Setup(v => v.ValidateAsync(
                TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), "id_token",
                It.IsAny<TokenTypePolicy>(), It.Is<ValidationOptions>(o => (o & ValidationOptions.ValidateLifetime) == 0)))
            .ReturnsAsync(idToken);

        await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Same(idToken, context.IdToken);
    }

    [Fact]
    public async Task ValidateAsync_ShouldMatchClientIdCaseSensitive()
    {
        var context = CreateContext("id_token", "Client_123");
        var idToken = CreateValidIdToken(TestConstants.DefaultClientId);

        _jwtValidator
            .Setup(v => v.ValidateAsync(
                TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), "id_token",
                It.IsAny<TokenTypePolicy>(), It.Is<ValidationOptions>(o => (o & ValidationOptions.ValidateLifetime) == 0)))
            .ReturnsAsync(idToken);

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(error);
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
    }

    [Fact]
    public async Task ValidateAsync_WithMultipleAudiences_ShouldFindMatchingClientId()
    {
        var context = CreateContext("id_token");
        var idToken = CreateValidIdToken("client_456", TestConstants.DefaultClientId, "client_789");

        _jwtValidator
            .Setup(v => v.ValidateAsync(
                TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), "id_token",
                It.IsAny<TokenTypePolicy>(), It.Is<ValidationOptions>(o => (o & ValidationOptions.ValidateLifetime) == 0)))
            .ReturnsAsync(idToken);

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(error);
        Assert.Same(idToken, context.IdToken);
    }
}
