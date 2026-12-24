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
using Abblix.Oidc.Server.Endpoints.Revocation;
using Abblix.Oidc.Server.Features.ClientAuthentication;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Tokens.Validation;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Revocation;

/// <summary>
/// Unit tests for <see cref="RevocationRequestValidator"/> verifying token revocation
/// validation per RFC 7009 specification.
/// </summary>
public class RevocationRequestValidatorTests
{
    private readonly Mock<ILogger<RevocationRequestValidator>> _logger;
    private readonly Mock<IClientAuthenticator> _clientAuthenticator;
    private readonly Mock<IAuthServiceJwtValidator> _jwtValidator;
    private readonly RevocationRequestValidator _validator;

    public RevocationRequestValidatorTests()
    {
        _logger = new Mock<ILogger<RevocationRequestValidator>>();
        _clientAuthenticator = new Mock<IClientAuthenticator>(MockBehavior.Strict);
        _jwtValidator = HostJwtValidator.Create();
        _validator = new RevocationRequestValidator(
            _logger.Object,
            _clientAuthenticator.Object,
            _jwtValidator.Object);
    }

    private static RevocationRequest CreateRevocationRequest(string token = "token_value")
    {
        return new RevocationRequest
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
    /// Per RFC 7009, client must be authenticated and token must be valid.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_WithValidClientAndToken_ShouldReturnValidRequest()
    {
        // Arrange
        var revocationRequest = CreateRevocationRequest();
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
        var result = await _validator.ValidateAsync(revocationRequest, clientRequest);

        // Assert
        Assert.True(result.TryGetSuccess(out var validRequest));
        Assert.Equal(revocationRequest, validRequest.Model);
        Assert.Equal(token, validRequest.Token);
        _clientAuthenticator.Verify(a => a.TryAuthenticateClientAsync(It.IsAny<ClientRequest>()), Times.Once);
        _jwtValidator.Verify(v => v.ValidateAsync(It.IsAny<string>(), It.IsAny<ValidationOptions>()), Times.Once);
    }

    /// <summary>
    /// Verifies client authentication failure handling.
    /// Per RFC 7009, unauthenticated clients should receive invalid_client error.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_WithInvalidClient_ShouldReturnInvalidClientError()
    {
        // Arrange
        var revocationRequest = CreateRevocationRequest();
        var clientRequest = CreateClientRequest();

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(It.IsAny<ClientRequest>()))
            .Returns(Task.FromResult<ClientInfo?>(null));

        // Act
        var result = await _validator.ValidateAsync(revocationRequest, clientRequest);

        // Assert
        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidClient, error.Error);
        Assert.Equal("The client is not authorized", error.ErrorDescription);
        _clientAuthenticator.Verify(a => a.TryAuthenticateClientAsync(It.IsAny<ClientRequest>()), Times.Once);
        _jwtValidator.VerifyNoOtherCalls();
    }

    /// <summary>
    /// RFC 7009 §5: "a client's request must contain a valid client_id, in the case of a public
    /// client, or valid client credentials, in the case of a confidential client" - a public
    /// client revoking its own token is protocol-legal, and the token-ownership check is the
    /// protection the spec actually mandates. Rejecting public clients here would leave SPA and
    /// native clients unable to revoke their refresh tokens on logout.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_WithPublicClient_ShouldValidateToken()
    {
        // Arrange
        var revocationRequest = CreateRevocationRequest();
        var clientRequest = CreateClientRequest();
        var publicClient = new ClientInfo(TestConstants.DefaultClientId)
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.None,
        };
        var token = CreateValidJsonWebToken();

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(It.IsAny<ClientRequest>()))
            .Returns(Task.FromResult<ClientInfo?>(publicClient));

        _jwtValidator
            .Setup(v => v.ValidateAsync(It.IsAny<string>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(token);

        // Act
        var result = await _validator.ValidateAsync(revocationRequest, clientRequest);

        // Assert
        Assert.True(result.TryGetSuccess(out var validRequest));
        Assert.Equal(token, validRequest.Token);
    }

    /// <summary>
    /// The refusal of a token quotes what its sender wrote, its algorithm among it, so the record of it stays on one
    /// line.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_WithInvalidJwt_RecordsTheRefusalOnOneLine()
    {
        using var log = new RecordingLoggerFactory();
        var validator = new RevocationRequestValidator(
            log.CreateLogger<RevocationRequestValidator>(), _clientAuthenticator.Object, _jwtValidator.Object);
        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(It.IsAny<ClientRequest>()))
            .ReturnsAsync(new ClientInfo(TestConstants.DefaultClientId));
        _jwtValidator
            .Setup(v => v.ValidateAsync(It.IsAny<string>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new JwtValidationError(JwtError.InvalidAlgorithm, "The algorithm is sent\r\nnext"));

        await validator.ValidateAsync(CreateRevocationRequest(), CreateClientRequest());

        var record = Assert.Single(log.Entries);
        Assert.Contains("sent", record.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(record.Message, char.IsControl);
    }

    /// <summary>
    /// Verifies JWT validation error handling.
    /// Per RFC 7009 section 2.2, invalid tokens should return success with null token.
    /// Invalid tokens do not cause error response since purpose is already achieved.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_WithInvalidJwt_ShouldReturnInvalidToken()
    {
        // Arrange
        var revocationRequest = CreateRevocationRequest();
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
        var result = await _validator.ValidateAsync(revocationRequest, clientRequest);

        // Assert
        Assert.True(result.TryGetSuccess(out var validRequest));
        Assert.Equal(revocationRequest, validRequest.Model);
        Assert.Null(validRequest.Token);
        _clientAuthenticator.Verify(a => a.TryAuthenticateClientAsync(It.IsAny<ClientRequest>()), Times.Once);
        _jwtValidator.Verify(v => v.ValidateAsync(It.IsAny<string>(), It.IsAny<ValidationOptions>()), Times.Once);
    }

    /// <summary>
    /// Verifies client ID mismatch handling.
    /// Per RFC 7009, token issued to different client should return success with null token.
    /// Prevents cross-client token revocation attacks.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_WithClientIdMismatch_ShouldReturnInvalidToken()
    {
        // Arrange
        var revocationRequest = CreateRevocationRequest();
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
        var result = await _validator.ValidateAsync(revocationRequest, clientRequest);

        // Assert
        Assert.True(result.TryGetSuccess(out var validRequest));
        Assert.Equal(revocationRequest, validRequest.Model);
        Assert.Null(validRequest.Token);
        _clientAuthenticator.Verify(a => a.TryAuthenticateClientAsync(It.IsAny<ClientRequest>()), Times.Once);
        _jwtValidator.Verify(v => v.ValidateAsync(It.IsAny<string>(), It.IsAny<ValidationOptions>()), Times.Once);
    }

    /// <summary>
    /// Verifies that client authentication is performed before token validation.
    /// Tests execution order.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_ShouldAuthenticateClientBeforeValidatingToken()
    {
        // Arrange
        var revocationRequest = CreateRevocationRequest();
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
        await _validator.ValidateAsync(revocationRequest, clientRequest);

        // Assert
        Assert.Equal(2, callOrder.Count);
        Assert.Equal("authenticate", callOrder[0]);
        Assert.Equal("validate", callOrder[1]);
    }

    /// <summary>
    /// Verifies that token validation is not called when client authentication fails.
    /// Per design: only authenticated clients can revoke tokens.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_WhenClientAuthFails_ShouldNotValidateToken()
    {
        // Arrange
        var revocationRequest = CreateRevocationRequest();
        var clientRequest = CreateClientRequest();

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(It.IsAny<ClientRequest>()))
            .Returns(Task.FromResult<ClientInfo?>(null));

        // Act
        await _validator.ValidateAsync(revocationRequest, clientRequest);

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
        var revocationRequest = CreateRevocationRequest(token);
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
        await _validator.ValidateAsync(revocationRequest, clientRequest);

        // Assert
        _jwtValidator.Verify(v => v.ValidateAsync(It.IsAny<string>(), It.IsAny<ValidationOptions>()), Times.Once);
    }

    /// <summary>
    /// Verifies that ValidRevocationRequest contains original request model.
    /// Tests preservation of request data.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_OnSuccess_ShouldPreserveRequestModel()
    {
        // Arrange
        var revocationRequest = CreateRevocationRequest();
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
        var result = await _validator.ValidateAsync(revocationRequest, clientRequest);

        // Assert
        Assert.True(result.TryGetSuccess(out var validRequest));
        Assert.Same(revocationRequest, validRequest.Model);
    }

    /// <summary>
    /// Verifies that ValidRevocationRequest contains validated JWT token.
    /// Tests token preservation in valid requests.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_OnSuccess_ShouldIncludeValidatedToken()
    {
        // Arrange
        var revocationRequest = CreateRevocationRequest();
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
        var result = await _validator.ValidateAsync(revocationRequest, clientRequest);

        // Assert
        Assert.True(result.TryGetSuccess(out var validRequest));
        Assert.Same(token, validRequest.Token);
    }

    /// <summary>
    /// Verifies that client ID is checked against token's client ID.
    /// Per RFC 7009, token ownership must be verified to prevent cross-client revocation.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_ShouldCheckTokenClientIdMatchesAuthenticatedClient()
    {
        // Arrange
        var revocationRequest = CreateRevocationRequest();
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
        var result = await _validator.ValidateAsync(revocationRequest, clientRequest);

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
    public async Task ValidateAsync_ActsOnlyOnTheTokensOfTheClientAsking_DecidedBeforeTheRecords(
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
        var validator = new RevocationRequestValidator(
            NullLogger<RevocationRequestValidator>.Instance, _clientAuthenticator.Object, jwtValidator);

        var result = await validator.ValidateAsync(CreateRevocationRequest(), CreateClientRequest());

        Assert.True(result.TryGetSuccess(out var validRequest));
        Assert.Equal(owned ? token : null, validRequest.Token);
        reader.Verify(
            v => v.ReadRecordsAsync(token, It.IsAny<ValidationOptions>()), owned ? Times.Once() : Times.Never());
    }

    /// <summary>
    /// The endpoint takes the typed tokens of its protocol; an ID token carries no type, or the generic one.
    /// </summary>
    [Theory]
    [InlineData(JsonWebTokenTypes.AccessToken, true)]
    [InlineData("application/at+jwt", true)]
    [InlineData(JwtTypes.RefreshToken, true)]
    [InlineData(JwtTypes.RegistrationAccessToken, true)]
    [InlineData(null, false)]
    [InlineData(JsonWebTokenTypes.Jwt, false)]
    [InlineData(JsonWebTokenTypes.LogoutToken, false)]
    [InlineData(JsonWebTokenTypes.TokenIntrospection, false)]
    public async Task ValidateAsync_TakesTheTokensOfItsProtocol(string? tokenType, bool taken)
    {
        var token = CreateValidJsonWebToken();
        token.Header.Type = tokenType;
        token.Payload.Subject = TestConstants.DefaultClientId;
        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(It.IsAny<ClientRequest>()))
            .ReturnsAsync(new ClientInfo(TestConstants.DefaultClientId));
        _jwtValidator
            .Setup(v => v.ValidateAsync(It.IsAny<string>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(token);

        var result = await _validator.ValidateAsync(CreateRevocationRequest(), CreateClientRequest());

        Assert.True(result.TryGetSuccess(out var validRequest));
        Assert.Equal(taken ? token : null, validRequest.Token);
    }
}
