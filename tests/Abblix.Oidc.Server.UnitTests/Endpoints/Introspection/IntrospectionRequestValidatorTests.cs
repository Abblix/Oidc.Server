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
using Abblix.Oidc.Server.Endpoints.Introspection;
using Abblix.Oidc.Server.Features.ClientAuthentication;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Tokens.Validation;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Abblix.Utils;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Introspection;

/// <summary>
/// Unit tests for <see cref="IntrospectionRequestValidator"/> verifying token introspection
/// validation per RFC 7662 specification.
/// </summary>
public class IntrospectionRequestValidatorTests
{
    private readonly Mock<ILogger<IntrospectionRequestValidator>> _logger;
    private readonly Mock<IClientAuthenticator> _clientAuthenticator;
    private readonly Mock<IAuthServiceJwtValidator> _jwtValidator;
    private readonly IntrospectionRequestValidator _validator;

    public IntrospectionRequestValidatorTests()
    {
        _logger = new Mock<ILogger<IntrospectionRequestValidator>>();
        _clientAuthenticator = new Mock<IClientAuthenticator>(MockBehavior.Strict);
        _jwtValidator = HostJwtValidator.Create();
        _validator = new IntrospectionRequestValidator(
            _logger.Object,
            _clientAuthenticator.Object,
            _jwtValidator.Object);
    }

    private static IntrospectionRequest CreateIntrospectionRequest(string token = "token_value")
    {
        return new IntrospectionRequest
        {
            Token = token,
            TokenTypeHint = "access_token",
        };
    }

    private static ClientRequest CreateClientRequest(string clientId = TestConstants.DefaultClientId)
    {
        return new ClientRequest
        {
            ClientId = clientId,
        };
    }

    private static JsonWebToken CreateValidJsonWebToken(string clientId = TestConstants.DefaultClientId)
    {
        var token = new JsonWebToken { Header = { Type = JsonWebTokenTypes.AccessToken } };
        token.Payload.ClientId = clientId;
        token.Payload.JwtId = "jwt_id_123";
        return token;
    }

    /// <summary>
    /// Verifies successful validation with valid client and token.
    /// Per RFC 7662, client must be authenticated and token must be valid.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_WithValidClientAndToken_ShouldReturnValidRequest()
    {
        // Arrange
        var introspectionRequest = CreateIntrospectionRequest();
        var clientRequest = CreateClientRequest();
        var clientInfo = new ClientInfo(TestConstants.DefaultClientId);
        var token = CreateValidJsonWebToken();

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(It.IsAny<ClientRequest>()))
            .Returns(Task.FromResult<ClientInfo?>(clientInfo));

        _jwtValidator
            .Setup(v => v.ValidateAsync(It.IsAny<string>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(token);

        // Act
        var result = await _validator.ValidateAsync(introspectionRequest, clientRequest);

        // Assert
        Assert.True(result.TryGetSuccess(out var validRequest));
        Assert.Equal(introspectionRequest, validRequest.Model);
        Assert.Equal(token, validRequest.Token);
        _clientAuthenticator.Verify(a => a.TryAuthenticateClientAsync(It.IsAny<ClientRequest>()), Times.Once);
        _jwtValidator.Verify(v => v.ValidateAsync(It.IsAny<string>(), It.IsAny<ValidationOptions>()), Times.Once);
    }

    /// <summary>
    /// Verifies client authentication failure handling.
    /// Per RFC 7662, unauthenticated clients should receive invalid_client error.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_WithInvalidClient_ShouldReturnInvalidClientError()
    {
        // Arrange
        var introspectionRequest = CreateIntrospectionRequest();
        var clientRequest = CreateClientRequest();

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(It.IsAny<ClientRequest>()))
            .Returns(Task.FromResult<ClientInfo?>(null));

        // Act
        var result = await _validator.ValidateAsync(introspectionRequest, clientRequest);

        // Assert
        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidClient, error.Error);
        Assert.Equal("The client is not authorized", error.ErrorDescription);
        _clientAuthenticator.Verify(a => a.TryAuthenticateClientAsync(It.IsAny<ClientRequest>()), Times.Once);
        _jwtValidator.VerifyNoOtherCalls();
    }

    /// <summary>
    /// Verifies that a public client (token_endpoint_auth_method = none) is rejected. RFC 7662 §2.1
    /// requires the introspection endpoint to require some form of authorization to prevent token
    /// scanning; a client_id alone is not a credential, so the token is never even validated.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_WithPublicClient_ShouldReturnInvalidClientError()
    {
        // Arrange
        var introspectionRequest = CreateIntrospectionRequest();
        var clientRequest = CreateClientRequest();
        var publicClient = new ClientInfo(TestConstants.DefaultClientId)
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.None,
        };

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(It.IsAny<ClientRequest>()))
            .Returns(Task.FromResult<ClientInfo?>(publicClient));

        // Act
        var result = await _validator.ValidateAsync(introspectionRequest, clientRequest);

        // Assert
        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidClient, error.Error);
        _jwtValidator.VerifyNoOtherCalls();
    }

    /// <summary>
    /// The refusal of a token quotes what its sender wrote, its algorithm among it, so the record of it stays on one
    /// line.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_WithInvalidJwt_RecordsTheRefusalOnOneLine()
    {
        using var log = new RecordingLoggerFactory();
        var validator = new IntrospectionRequestValidator(
            log.CreateLogger<IntrospectionRequestValidator>(), _clientAuthenticator.Object, _jwtValidator.Object);
        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(It.IsAny<ClientRequest>()))
            .ReturnsAsync(new ClientInfo(TestConstants.DefaultClientId));
        _jwtValidator
            .Setup(v => v.ValidateAsync(It.IsAny<string>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new JwtValidationError(JwtError.InvalidAlgorithm, "The algorithm is sent\r\nnext"));

        await validator.ValidateAsync(CreateIntrospectionRequest(), CreateClientRequest());

        var record = Assert.Single(log.Entries);
        Assert.Contains("sent", record.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(record.Message, char.IsControl);
    }

    /// <summary>
    /// Verifies JWT validation error handling.
    /// Per RFC 7662, invalid tokens should return inactive token response.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_WithInvalidJwt_ShouldReturnInvalidToken()
    {
        // Arrange
        var introspectionRequest = CreateIntrospectionRequest();
        var clientRequest = CreateClientRequest();
        var clientInfo = new ClientInfo(TestConstants.DefaultClientId);
        var validationError = new JwtValidationError(
            JwtError.InvalidToken,
            "Token is expired");

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(It.IsAny<ClientRequest>()))
            .Returns(Task.FromResult<ClientInfo?>(clientInfo));

        _jwtValidator
            .Setup(v => v.ValidateAsync(It.IsAny<string>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(validationError);

        // Act
        var result = await _validator.ValidateAsync(introspectionRequest, clientRequest);

        // Assert
        Assert.True(result.TryGetSuccess(out var validRequest));
        Assert.Equal(introspectionRequest, validRequest.Model);
        Assert.Null(validRequest.Token);
        _clientAuthenticator.Verify(a => a.TryAuthenticateClientAsync(It.IsAny<ClientRequest>()), Times.Once);
        _jwtValidator.Verify(v => v.ValidateAsync(It.IsAny<string>(), It.IsAny<ValidationOptions>()), Times.Once);
    }

    /// <summary>
    /// Verifies client ID mismatch handling.
    /// Per RFC 7662, token issued to different client should return inactive.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_WithClientIdMismatch_ShouldReturnInvalidToken()
    {
        // Arrange
        var introspectionRequest = CreateIntrospectionRequest();
        var clientRequest = CreateClientRequest();
        var clientInfo = new ClientInfo(TestConstants.DefaultClientId);
        var token = CreateValidJsonWebToken("different_client");

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(It.IsAny<ClientRequest>()))
            .Returns(Task.FromResult<ClientInfo?>(clientInfo));

        _jwtValidator
            .Setup(v => v.ValidateAsync(It.IsAny<string>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(token);

        // Act
        var result = await _validator.ValidateAsync(introspectionRequest, clientRequest);

        // Assert
        Assert.True(result.TryGetSuccess(out var validRequest));
        Assert.Equal(introspectionRequest, validRequest.Model);
        Assert.Null(validRequest.Token);
        _clientAuthenticator.Verify(a => a.TryAuthenticateClientAsync(It.IsAny<ClientRequest>()), Times.Once);
        _jwtValidator.Verify(v => v.ValidateAsync(It.IsAny<string>(), It.IsAny<ValidationOptions>()), Times.Once);
    }

    /// <summary>
    /// A token of another client is an ordinary answer, and only a token that is not valid is reported to the operator.
    /// </summary>
    [Theory]
    [InlineData(true, 0)]
    [InlineData(false, 1)]
    public async Task ValidateAsync_ReportsOnlyATokenThatIsNotValid(bool valid, int reported)
    {
        Result<JsonWebToken, JwtValidationError> verdict = valid
            ? CreateValidJsonWebToken("different_client")
            : new JwtValidationError(JwtError.InvalidToken, "expired");
        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(It.IsAny<ClientRequest>()))
            .ReturnsAsync(new ClientInfo(TestConstants.DefaultClientId));
        _jwtValidator
            .Setup(v => v.ValidateAsync(It.IsAny<string>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(verdict);
        using var log = new RecordingLoggerFactory();
        var validator = new IntrospectionRequestValidator(
            log.CreateLogger<IntrospectionRequestValidator>(), _clientAuthenticator.Object, _jwtValidator.Object);

        await validator.ValidateAsync(CreateIntrospectionRequest(), CreateClientRequest());

        Assert.Equal(reported, log.Entries.Count);
    }

    /// <summary>
    /// Verifies that client authentication is performed before token validation.
    /// Tests execution order.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_ShouldAuthenticateClientBeforeValidatingToken()
    {
        // Arrange
        var introspectionRequest = CreateIntrospectionRequest();
        var clientRequest = CreateClientRequest();
        var clientInfo = new ClientInfo(TestConstants.DefaultClientId);
        var token = CreateValidJsonWebToken();

        var callOrder = new System.Collections.Generic.List<string>();

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(It.IsAny<ClientRequest>()))
            .Callback(new Action<ClientRequest>(_ => callOrder.Add("authenticate")))
            .Returns(Task.FromResult<ClientInfo?>(clientInfo));

        _jwtValidator
            .Setup(v => v.ValidateAsync(It.IsAny<string>(), It.IsAny<ValidationOptions>()))
            .Callback(new Action<string, ValidationOptions>((_, __) => callOrder.Add("validate")))
            .ReturnsAsync(token);

        // Act
        await _validator.ValidateAsync(introspectionRequest, clientRequest);

        // Assert
        Assert.Equal(2, callOrder.Count);
        Assert.Equal("authenticate", callOrder[0]);
        Assert.Equal("validate", callOrder[1]);
    }

    /// <summary>
    /// Verifies that token validation is not called when client authentication fails.
    /// Per design: only authenticated clients can introspect tokens.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_WhenClientAuthFails_ShouldNotValidateToken()
    {
        // Arrange
        var introspectionRequest = CreateIntrospectionRequest();
        var clientRequest = CreateClientRequest();

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(It.IsAny<ClientRequest>()))
            .Returns(Task.FromResult<ClientInfo?>(null));

        // Act
        await _validator.ValidateAsync(introspectionRequest, clientRequest);

        // Assert
        _clientAuthenticator.Verify(a => a.TryAuthenticateClientAsync(It.IsAny<ClientRequest>()), Times.Once);
        _jwtValidator.VerifyNoOtherCalls();
    }

    /// <summary>
    /// Verifies that token is passed to JWT validator.
    /// Tests data flow from request to validator.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_ShouldPassTokenToJwtValidator()
    {
        // Arrange
        var token = "specific_token_value_123";
        var introspectionRequest = CreateIntrospectionRequest(token);
        var clientRequest = CreateClientRequest();
        var clientInfo = new ClientInfo(TestConstants.DefaultClientId);
        var jwt = CreateValidJsonWebToken();

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(It.IsAny<ClientRequest>()))
            .Returns(Task.FromResult<ClientInfo?>(clientInfo));

        _jwtValidator
            .Setup(v => v.ValidateAsync(It.IsAny<string>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(jwt);

        // Act
        await _validator.ValidateAsync(introspectionRequest, clientRequest);

        // Assert
        _jwtValidator.Verify(v => v.ValidateAsync(It.IsAny<string>(), It.IsAny<ValidationOptions>()), Times.Once);
    }

    /// <summary>
    /// Verifies that ValidIntrospectionRequest contains original request model.
    /// Tests preservation of request data.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_OnSuccess_ShouldPreserveRequestModel()
    {
        // Arrange
        var introspectionRequest = CreateIntrospectionRequest();
        var clientRequest = CreateClientRequest();
        var clientInfo = new ClientInfo(TestConstants.DefaultClientId);
        var token = CreateValidJsonWebToken();

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(It.IsAny<ClientRequest>()))
            .Returns(Task.FromResult<ClientInfo?>(clientInfo));

        _jwtValidator
            .Setup(v => v.ValidateAsync(It.IsAny<string>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(token);

        // Act
        var result = await _validator.ValidateAsync(introspectionRequest, clientRequest);

        // Assert
        Assert.True(result.TryGetSuccess(out var validRequest));
        Assert.Same(introspectionRequest, validRequest.Model);
    }

    /// <summary>
    /// Verifies that ValidIntrospectionRequest contains validated JWT token.
    /// Tests token preservation in valid requests.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_OnSuccess_ShouldIncludeValidatedToken()
    {
        // Arrange
        var introspectionRequest = CreateIntrospectionRequest();
        var clientRequest = CreateClientRequest();
        var clientInfo = new ClientInfo(TestConstants.DefaultClientId);
        var token = CreateValidJsonWebToken();

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(It.IsAny<ClientRequest>()))
            .Returns(Task.FromResult<ClientInfo?>(clientInfo));

        _jwtValidator
            .Setup(v => v.ValidateAsync(It.IsAny<string>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(token);

        // Act
        var result = await _validator.ValidateAsync(introspectionRequest, clientRequest);

        // Assert
        Assert.True(result.TryGetSuccess(out var validRequest));
        Assert.Same(token, validRequest.Token);
    }

    /// <summary>
    /// Verifies that client ID is checked against token's client ID.
    /// Per RFC 7662, token ownership must be verified.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_ShouldCheckTokenClientIdMatchesAuthenticatedClient()
    {
        // Arrange
        var introspectionRequest = CreateIntrospectionRequest();
        var clientRequest = CreateClientRequest();
        var clientInfo = new ClientInfo(TestConstants.DefaultClientId);
        var token = CreateValidJsonWebToken();

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(It.IsAny<ClientRequest>()))
            .Returns(Task.FromResult<ClientInfo?>(clientInfo));

        _jwtValidator
            .Setup(v => v.ValidateAsync(It.IsAny<string>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(token);

        // Act
        var result = await _validator.ValidateAsync(introspectionRequest, clientRequest);

        // Assert
        Assert.True(result.TryGetSuccess(out var validRequest));
        Assert.NotNull(validRequest.Token);
        Assert.Equal(clientInfo.ClientId, validRequest.Token.Payload.ClientId);
    }

    // Ownership is decided before the records are read: reading those of a superseded refresh token revokes
    // its grant.
    [Theory]
    [InlineData(JsonWebTokenTypes.AccessToken, TestConstants.DefaultClientId, null, true)]
    [InlineData(JwtTypes.RefreshToken, TestConstants.DefaultClientId, null, true)]
    [InlineData(JwtTypes.RegistrationAccessToken, null, TestConstants.DefaultClientId, true)]
    [InlineData(JsonWebTokenTypes.AccessToken, "different_client", TestConstants.DefaultClientId, false)]
    [InlineData(JsonWebTokenTypes.AccessToken, null, TestConstants.DefaultClientId, false)]
    [InlineData(JwtTypes.RefreshToken, "different_client", null, false)]
    [InlineData(JwtTypes.RegistrationAccessToken, null, "different_client", false)]
    [InlineData(JwtTypes.RegistrationAccessToken, TestConstants.DefaultClientId, "different_client", false)]
    [InlineData(JwtTypes.InitialAccessToken, null, "registration-portal", false)]
    [InlineData(JwtTypes.InitialAccessToken, TestConstants.DefaultClientId, TestConstants.DefaultClientId, false)]
    public async Task ValidateAsync_ReportsOnlyTheTokensOfTheClientAsking_DecidedBeforeTheRecords(
        string type, string? clientIdClaim, string? subject, bool owned)
    {
        var token = new JsonWebToken { Header = { Type = type } };
        token.Payload.ClientId = clientIdClaim;
        token.Payload.Subject = subject;
        token.Payload.JwtId = "jwt_id_123";
        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(It.IsAny<ClientRequest>()))
            .ReturnsAsync(new ClientInfo(TestConstants.DefaultClientId));
        var jwtValidator = HostJwtValidator.Reading(out var reader);
        reader
            .Setup(v => v.ReadAuthenticAsync(It.IsAny<string>(), JwtTypes.IntrospectableTokens, It.IsAny<ValidationOptions>()))
            .ReturnsAsync(token);
        reader
            .Setup(v => v.ReadRecordsAsync(token, It.IsAny<ValidationOptions>()))
            .ReturnsAsync(token);
        var validator = new IntrospectionRequestValidator(
            NullLogger<IntrospectionRequestValidator>.Instance, _clientAuthenticator.Object, jwtValidator);

        var result = await validator.ValidateAsync(CreateIntrospectionRequest(), CreateClientRequest());

        Assert.True(result.TryGetSuccess(out var validRequest));
        Assert.Equal(owned ? token : null, validRequest.Token);
        reader.Verify(
            v => v.ReadRecordsAsync(token, It.IsAny<ValidationOptions>()), owned ? Times.Once() : Times.Never());
    }

    // RFC 7662 section 4: a protected resource may be told about a token that is not its own.
    [Fact]
    public async Task ValidateAsync_ReportsAnotherClientsToken_ToAClientAuthorizedToIntrospectIt()
    {
        var token = CreateValidJsonWebToken("different_client");
        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(It.IsAny<ClientRequest>()))
            .ReturnsAsync(new ClientInfo(TestConstants.DefaultClientId) { AllowCrossClientIntrospection = true });
        _jwtValidator
            .Setup(v => v.ValidateAsync(It.IsAny<string>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(token);

        var result = await _validator.ValidateAsync(CreateIntrospectionRequest(), CreateClientRequest());

        Assert.True(result.TryGetSuccess(out var validRequest));
        Assert.Same(token, validRequest.Token);
    }

    /// <summary>
    /// The endpoint takes the typed tokens of its protocol; an ID token carries no type, or the generic one.
    /// </summary>
    [Theory]
    [InlineData(JsonWebTokenTypes.AccessToken, true)]
    [InlineData("application/at+jwt", true)]
    [InlineData(JwtTypes.RefreshToken, true)]
    [InlineData(JwtTypes.RegistrationAccessToken, true)]
    [InlineData(JwtTypes.InitialAccessToken, true)]
    [InlineData(null, false)]
    [InlineData(JsonWebTokenTypes.Jwt, false)]
    [InlineData(JsonWebTokenTypes.LogoutToken, false)]
    [InlineData(JsonWebTokenTypes.TokenIntrospection, false)]
    public async Task ValidateAsync_TakesTheTokensOfItsProtocol(string? tokenType, bool taken)
    {
        var token = CreateValidJsonWebToken();
        token.Header.Type = tokenType;
        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(It.IsAny<ClientRequest>()))
            .ReturnsAsync(new ClientInfo(TestConstants.DefaultClientId) { AllowCrossClientIntrospection = true });
        _jwtValidator
            .Setup(v => v.ValidateAsync(It.IsAny<string>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(token);

        var result = await _validator.ValidateAsync(CreateIntrospectionRequest(), CreateClientRequest());

        Assert.True(result.TryGetSuccess(out var validRequest));
        Assert.Equal(taken ? token : null, validRequest.Token);
    }
}
