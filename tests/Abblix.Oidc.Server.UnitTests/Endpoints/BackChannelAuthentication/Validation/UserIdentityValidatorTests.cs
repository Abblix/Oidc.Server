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
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.BackChannelAuthentication.Validation;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.Tokens.Validation;
using Abblix.Oidc.Server.Model;
using Moq;
using Xunit;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.BackChannelAuthentication.Validation;

public class UserIdentityValidatorTests
{
    // Any instant will do: a hint's lifetime is not validated, and only the claim's presence tells an ID token
    // from a signed UserInfo response.
    private static readonly DateTimeOffset Expiry = new(2024, 1, 15, 12, 0, 0, TimeSpan.Zero);

    private readonly Mock<IAuthServiceJwtValidator> _idTokenValidator;
    private readonly Mock<IClientJwtValidator> _clientJwtValidator;
    private readonly UserIdentityValidator _validator;

    public UserIdentityValidatorTests()
    {
        _idTokenValidator = new Mock<IAuthServiceJwtValidator>(MockBehavior.Strict);
        _clientJwtValidator = new Mock<IClientJwtValidator>(MockBehavior.Strict);
        _validator = new UserIdentityValidator(
            new IdTokenHintParser(_idTokenValidator.Object, Mock.Of<IClientInfoProvider>()), _clientJwtValidator.Object, new Mock<IClientInfoProvider>().Object);
    }

    private BackChannelAuthenticationValidationContext CreateContext(
        string? loginHint = null,
        string? loginHintToken = null,
        string? idTokenHint = null,
        bool parseLoginHintTokenAsJwt = false)
    {
        var request = new BackChannelAuthenticationRequest
        {
            Scope = [TestConstants.DefaultScope],
            LoginHint = loginHint,
            LoginHintToken = loginHintToken,
            IdTokenHint = idTokenHint
        };

        var clientRequest = new ClientRequest { ClientId = "test-client" };

        return new BackChannelAuthenticationValidationContext(request, clientRequest)
        {
            ClientInfo = new ClientInfo("test-client")
            {
                ParseLoginHintTokenAsJwt = parseLoginHintTokenAsJwt
            }
        };
    }

    [Fact]
    public async Task ValidateAsync_WithNoIdentityHint_ShouldReturnInvalidRequest()
    {
        var context = CreateContext();

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRequest, result.Error);
        Assert.Equal("The user's identity is unknown.", result.ErrorDescription);
    }

    [Fact]
    public async Task ValidateAsync_WithOnlyLoginHint_ShouldReturnNull()
    {
        var context = CreateContext(loginHint: "user@example.com");

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithLoginHintTokenNotParsed_ShouldReturnNull()
    {
        var context = CreateContext(
            loginHintToken: "opaque-token",
            parseLoginHintTokenAsJwt: false);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Null(context.LoginHintToken);
    }

    [Fact]
    public async Task ValidateAsync_WithValidLoginHintTokenJwt_ShouldReturnNull()
    {
        var token = new JsonWebToken();

        _clientJwtValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), It.IsAny<string>(), It.IsAny<TokenTypePolicy>(), It.IsAny<System.Collections.Generic.IReadOnlySet<string>?>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new ValidJsonWebToken(token, new ClientInfo("test-client")));

        var context = CreateContext(
            loginHintToken: "jwt-token",
            parseLoginHintTokenAsJwt: true);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Same(token, context.LoginHintToken);
    }

    // CIBA Core 1.0 leaves the login_hint_token format to the deployment, so its type is judged after
    // validation (RFC 8725 section 3.11).
    [Theory]
    [InlineData(JsonWebTokenTypes.AccessToken)]
    [InlineData(JsonWebTokenTypes.ClientAuthentication)]
    public async Task ValidateAsync_LoginHintTokenOfAnotherKind_ShouldReturnInvalidRequest(string tokenType)
    {
        var token = new JsonWebToken { Header = { Type = tokenType } };

        _clientJwtValidator
            .Setup(v => v.ValidateAsync(
                TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), "jwt-token", TokenTypesArg.Is(TokenTypePolicy.CheckedByCaller), It.IsAny<System.Collections.Generic.IReadOnlySet<string>?>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new ValidJsonWebToken(token, new ClientInfo("test-client")));

        var context = CreateContext(
            loginHintToken: "jwt-token",
            parseLoginHintTokenAsJwt: true);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRequest, result.Error);
    }

    [Fact]
    public async Task ValidateAsync_LoginHintTokenForDifferentClient_ShouldReturnInvalidRequest()
    {
        var token = new JsonWebToken();

        _clientJwtValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), It.IsAny<string>(), It.IsAny<TokenTypePolicy>(), It.IsAny<System.Collections.Generic.IReadOnlySet<string>?>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new ValidJsonWebToken(token, new ClientInfo("different-client")));

        var context = CreateContext(
            loginHintToken: "jwt-token",
            parseLoginHintTokenAsJwt: true);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRequest, result.Error);
        Assert.Equal("LoginHintToken issued by another client.", result.ErrorDescription);
    }

    [Fact]
    public async Task ValidateAsync_LoginHintTokenValidationFails_ShouldReturnInvalidRequest()
    {
        var validationError = new JwtValidationError(JwtError.TokenAlreadyUsed, "Already used");

        _clientJwtValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), It.IsAny<string>(), It.IsAny<TokenTypePolicy>(), It.IsAny<System.Collections.Generic.IReadOnlySet<string>?>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(validationError);

        var context = CreateContext(
            loginHintToken: "invalid-jwt",
            parseLoginHintTokenAsJwt: true);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        // Pin the error code, the stable contract, not the description wording.
        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRequest, result.Error);
    }

    // A token the client declared to be a JWT that fails validation is refused, not treated as no usable hint.
    [Fact]
    public async Task ValidateAsync_LoginHintTokenWithInvalidTokenError_ShouldReturnInvalidRequest()
    {
        var validationError = new JwtValidationError(JwtError.InvalidToken, "Not a JWT");

        _clientJwtValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), It.IsAny<string>(), It.IsAny<TokenTypePolicy>(), It.IsAny<System.Collections.Generic.IReadOnlySet<string>?>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(validationError);

        var context = CreateContext(
            loginHintToken: "not-jwt",
            parseLoginHintTokenAsJwt: true);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        // Pin the error code, the stable contract, not the description wording.
        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRequest, result.Error);
    }

    [Fact]
    public async Task ValidateAsync_WithValidIdTokenHint_ShouldReturnNull()
    {
        var token = new JsonWebToken
        {
            Payload = { Subject = "user_42", Audiences = ["test-client"], ExpiresAt = Expiry },
        };

        _idTokenValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), It.IsAny<string>(), It.IsAny<TokenTypePolicy>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(token);

        var context = CreateContext(idTokenHint: "id-token");

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Same(token, context.IdToken);
    }

    // A JARM response JWT passes the parser and audience check but has no sub, so accepting it would start an
    // authentication bound to nobody: CIBA Core 1.0 section 13 answers unknown_user_id.
    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public async Task ValidateAsync_IdTokenHintWithoutSubject_ShouldReturnUnknownUserId(string? subject)
    {
        var token = new JsonWebToken
        {
            Payload = { Subject = subject, Audiences = ["test-client"], ExpiresAt = Expiry },
        };

        _idTokenValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), It.IsAny<string>(), It.IsAny<TokenTypePolicy>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(token);

        var context = CreateContext(idTokenHint: "id-token");

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.UnknownUserId, result.Error);
        Assert.Null(context.IdToken);
    }

    // aud names the client (OpenID Connect Core 1.0 section 2) but the shared validator accepts only the issuer.
    // The mock ignores the options it is handed, so the test asserts them.
    [Fact]
    public async Task ValidateAsync_IdTokenHint_ShouldNotUseTheSharedAudienceCheck()
    {
        var token = new JsonWebToken
        {
            Payload = { Audiences = ["test-client"] },
        };

        ValidationOptions? capturedOptions = null;
        _idTokenValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), It.IsAny<string>(), It.IsAny<TokenTypePolicy>(), It.IsAny<ValidationOptions>()))
            .Callback(new Action<TenantDefinition, ClientInfo?, IClientInfoProvider, string, TokenTypePolicy, ValidationOptions>((_, _, _, _, _, options) => capturedOptions = options))
            .ReturnsAsync(token);

        var context = CreateContext(idTokenHint: "id-token");

        await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(capturedOptions);
        Assert.False(capturedOptions.Value.HasFlag(ValidationOptions.ValidateAudience));
    }

    // RFC 8725 section 3.12: the id_token_hint must be an ID Token. One of this server's own token classes,
    // such as a stolen access token, is rejected even when its audience matches the client.
    [Fact]
    public async Task ValidateAsync_IdTokenHintWrongType_ShouldReturnInvalidRequest()
    {
        _idTokenValidator
            .Setup(v => v.ValidateAsync(
                TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), "access-token-as-hint", TokenTypesArg.Is(JwtTypes.IdTokens), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new JwtValidationError(JwtError.InvalidTokenType, "an access token"));

        var context = CreateContext(idTokenHint: "access-token-as-hint");

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRequest, result.Error);
    }

    [Fact]
    public async Task ValidateAsync_IdTokenHintWrongAudience_ShouldReturnInvalidRequest()
    {
        var token = new JsonWebToken
        {
            Payload = { Audiences = ["different-client"], ExpiresAt = Expiry },
        };

        _idTokenValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), It.IsAny<string>(), It.IsAny<TokenTypePolicy>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(token);

        var context = CreateContext(idTokenHint: "id-token");

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRequest, result.Error);
        Assert.Contains("issued for the client other than specified", result.ErrorDescription);
    }

    [Fact]
    public async Task ValidateAsync_IdTokenHintValidationFails_ShouldReturnInvalidRequest()
    {
        var validationError = new JwtValidationError(JwtError.TokenAlreadyUsed, "Already used");

        _idTokenValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), It.IsAny<string>(), It.IsAny<TokenTypePolicy>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(validationError);

        var context = CreateContext(idTokenHint: "invalid-id-token");

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRequest, result.Error);
        Assert.Contains("invalid token", result.ErrorDescription);
    }

    [Fact]
    public async Task ValidateAsync_WithTwoIdentityHints_ShouldReturnInvalidRequest()
    {
        var context = CreateContext(
            loginHint: "user@example.com",
            loginHintToken: "token");

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRequest, result.Error);
        Assert.Equal("User identity is not determined due to conflicting hints.", result.ErrorDescription);
    }

    [Fact]
    public async Task ValidateAsync_WithThreeIdentityHints_ShouldReturnInvalidRequest()
    {
        var context = CreateContext(
            loginHint: "user@example.com",
            loginHintToken: "token",
            idTokenHint: "id-token");

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRequest, result.Error);
        Assert.Contains("conflicting hints", result.ErrorDescription);
    }

    [Fact]
    public async Task ValidateAsync_IdTokenHintValidation_ShouldSkipLifetimeCheck()
    {
        var token = new JsonWebToken { Payload = { Audiences = ["test-client"] } };

        ValidationOptions? capturedOptions = null;
        _idTokenValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), It.IsAny<string>(), It.IsAny<TokenTypePolicy>(), It.IsAny<ValidationOptions>()))
            .Callback(new Action<TenantDefinition, ClientInfo?, IClientInfoProvider, string, TokenTypePolicy, ValidationOptions>((_, _, _, _, _, options) => capturedOptions = options))
            .ReturnsAsync(token);

        var context = CreateContext(idTokenHint: "id-token");

        await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(capturedOptions);
        Assert.False(capturedOptions.Value.HasFlag(ValidationOptions.ValidateLifetime));
    }
}
