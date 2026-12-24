// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.BackChannelAuthentication.Validation;
using Abblix.Oidc.Server.Features.ClientAuthentication;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Model;
using Moq;
using Xunit;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.BackChannelAuthentication.Validation;

/// <summary>
/// Unit tests for <see cref="ClientValidator"/> verifying CIBA client authentication
/// and authorization per OpenID Connect CIBA specification.
/// </summary>
public class ClientValidatorTests
{
    private readonly Mock<IClientAuthenticator> _clientAuthenticator;
    private readonly ClientValidator _validator;

    public ClientValidatorTests()
    {
        _clientAuthenticator = new Mock<IClientAuthenticator>(MockBehavior.Strict);
        _validator = new ClientValidator(_clientAuthenticator.Object);
    }

    private BackChannelAuthenticationValidationContext CreateContext()
    {
        var request = new BackChannelAuthenticationRequest
        {
            Scope = [TestConstants.DefaultScope, "profile"],
        };

        var clientRequest = new ClientRequest
        {
            ClientId = "test-client",
        };

        return new BackChannelAuthenticationValidationContext(request, clientRequest);
    }

    /// <summary>
    /// Verifies successful validation when client is authenticated and authorized for CIBA.
    /// Per CIBA specification, client must be authenticated and grant CIBA permission.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_WithValidCibaClient_ShouldReturnNull()
    {
        // Arrange
        var context = CreateContext();
        var clientInfo = new ClientInfo("test-client")
        {
            AllowedGrantTypes = [GrantTypes.Ciba],
            BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Poll
        };

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(context.ClientRequest))
            .ReturnsAsync(clientInfo);

        // Act
        var result = await _validator.ValidateAsync(context);

        // Assert
        Assert.Null(result);
        Assert.Same(clientInfo, context.ClientInfo);
    }

    /// <summary>
    /// Verifies validation succeeds when client has multiple grant types including CIBA.
    /// Clients can support multiple authentication flows simultaneously.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_WithMultipleGrantTypesIncludingCiba_ShouldReturnNull()
    {
        // Arrange
        var context = CreateContext();
        var clientInfo = new ClientInfo("test-client")
        {
            AllowedGrantTypes = [GrantTypes.AuthorizationCode, GrantTypes.Ciba, GrantTypes.RefreshToken],
            BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Poll
        };

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(context.ClientRequest))
            .ReturnsAsync(clientInfo);

        // Act
        var result = await _validator.ValidateAsync(context);

        // Assert
        Assert.Null(result);
    }

    /// <summary>
    /// Verifies error when client authentication fails: CIBA Core 1.0 section 13 lists invalid_client,
    /// "Client authentication failed", under HTTP 401.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_WithUnauthenticatedClient_ShouldReturnInvalidClient()
    {
        // Arrange
        var context = CreateContext();

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(context.ClientRequest))
            .ReturnsAsync((ClientInfo?)null);

        // Act
        var result = await _validator.ValidateAsync(context);

        // Assert
        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClient, result.Error);
        Assert.Equal("The client is not authorized", result.ErrorDescription);
    }

    /// <summary>
    /// A client that authenticated but has no token delivery mode cannot use the flow: CIBA Core 1.0 section 13,
    /// unauthorized_client. invalid_client would be answered with a 401 challenging credentials that worked.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_WithoutDeliveryMode_ShouldReturnUnauthorizedClient()
    {
        // Arrange
        var context = CreateContext();
        var clientInfo = new ClientInfo("test-client")
        {
            AllowedGrantTypes = [GrantTypes.Ciba],
            BackChannelTokenDeliveryMode = null,
        };

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(context.ClientRequest))
            .ReturnsAsync(clientInfo);

        // Act
        var result = await _validator.ValidateAsync(context);

        // Assert
        Assert.Equal(ErrorCodes.UnauthorizedClient, Assert.IsType<OidcError>(result).Error);
    }

    /// <summary>
    /// Verifies error when client doesn't support CIBA grant type.
    /// Per CIBA specification, only clients explicitly configured for CIBA can use it.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_WithoutCibaGrantType_ShouldReturnUnauthorizedClient()
    {
        // Arrange
        var context = CreateContext();
        var clientInfo = new ClientInfo("test-client")
        {
            AllowedGrantTypes = [GrantTypes.AuthorizationCode, GrantTypes.RefreshToken]
        };

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(context.ClientRequest))
            .ReturnsAsync(clientInfo);

        // Act
        var result = await _validator.ValidateAsync(context);

        // Assert
        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.UnauthorizedClient, result.Error);
        Assert.Equal("The Client is not authorized to use this authentication flow", result.ErrorDescription);
    }

    /// <summary>
    /// Verifies error when client has empty grant types array.
    /// Clients with no configured grant types cannot authenticate.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_WithEmptyGrantTypes_ShouldReturnUnauthorizedClient()
    {
        // Arrange
        var context = CreateContext();
        var clientInfo = new ClientInfo("test-client")
        {
            AllowedGrantTypes = []
        };

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(context.ClientRequest))
            .ReturnsAsync(clientInfo);

        // Act
        var result = await _validator.ValidateAsync(context);

        // Assert
        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.UnauthorizedClient, result.Error);
    }

    /// <summary>
    /// Verifies ClientInfo is set on context upon successful validation.
    /// Per validation pattern, context must be populated for downstream validators.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_OnSuccess_ShouldSetClientInfoOnContext()
    {
        // Arrange
        var context = CreateContext();
        var clientInfo = new ClientInfo("test-client")
        {
            AllowedGrantTypes = [GrantTypes.Ciba],
            BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Poll,
            ClientName = "Test Client"
        };

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(context.ClientRequest))
            .ReturnsAsync(clientInfo);

        // Act
        await _validator.ValidateAsync(context);

        // Assert
        Assert.Same(clientInfo, context.ClientInfo);
        Assert.Equal("Test Client", context.ClientInfo.ClientName);
    }

    /// <summary>
    /// Verifies client authenticator is called with correct client request.
    /// Ensures proper delegation to authentication service.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_ShouldCallClientAuthenticatorWithCorrectRequest()
    {
        // Arrange
        var context = CreateContext();
        var clientInfo = new ClientInfo("test-client")
        {
            AllowedGrantTypes = [GrantTypes.Ciba],
            BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Poll
        };

        ClientRequest? capturedRequest = null;
        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(It.IsAny<ClientRequest>()))
            .Callback<ClientRequest>(r => capturedRequest = r)
            .ReturnsAsync(clientInfo);

        // Act
        await _validator.ValidateAsync(context);

        // Assert
        Assert.NotNull(capturedRequest);
        Assert.Same(context.ClientRequest, capturedRequest);
    }

    /// <summary>
    /// Verifies validation with confidential client credentials.
    /// CIBA typically requires confidential clients for security.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_WithConfidentialClient_ShouldSucceed()
    {
        // Arrange
        var context = CreateContext();
        context.ClientRequest.ClientSecret = "secret123";

        var clientInfo = new ClientInfo("test-client")
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretPost,
            AllowedGrantTypes = [GrantTypes.Ciba],
            BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Poll
        };

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(context.ClientRequest))
            .ReturnsAsync(clientInfo);

        // Act
        var result = await _validator.ValidateAsync(context);

        // Assert
        Assert.Null(result);
    }

    /// <summary>
    /// Verifies case-sensitive grant type matching.
    /// Grant type comparison must be exact per OIDC specification.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_WithIncorrectCaseGrantType_ShouldReturnError()
    {
        // Arrange
        var context = CreateContext();
        var clientInfo = new ClientInfo("test-client")
        {
            AllowedGrantTypes = ["urn:openid:params:grant-type:CIBA"] // Wrong case
        };

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(context.ClientRequest))
            .ReturnsAsync(clientInfo);

        // Act
        var result = await _validator.ValidateAsync(context);

        // Assert
        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.UnauthorizedClient, result.Error);
    }

    // A pairwise client is given an end user's identifier only through the URI of its delivery mode within its sector,
    // and by a key it publishes there in poll and ping, so the flow is closed to one with neither
    [Theory]
    [InlineData(BackchannelTokenDeliveryModes.Poll, "https://elsewhere.example.net/keys", ClientAuthenticationMethods.PrivateKeyJwt, null, false)]
    [InlineData(BackchannelTokenDeliveryModes.Poll, "https://client.example.com/keys", ClientAuthenticationMethods.ClientSecretBasic, null, false)]
    [InlineData(BackchannelTokenDeliveryModes.Ping, "https://client.example.com/keys", ClientAuthenticationMethods.ClientSecretBasic, null, false)]
    [InlineData(BackchannelTokenDeliveryModes.Push, null, ClientAuthenticationMethods.ClientSecretBasic, "https://elsewhere.example.net/notify", false)]
    [InlineData(BackchannelTokenDeliveryModes.Poll, "https://client.example.com/keys", ClientAuthenticationMethods.PrivateKeyJwt, null, true)]
    [InlineData(BackchannelTokenDeliveryModes.Push, null, ClientAuthenticationMethods.ClientSecretBasic, "https://client.example.com/notify", true)]
    public async Task APairwiseClient_IsAdmittedOnlyWithItsSectorProven(
        string deliveryMode, string? jwksUri, string authenticationMethod, string? notificationEndpoint, bool admitted)
    {
        var context = CreateContext();
        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(context.ClientRequest))
            .ReturnsAsync(new ClientInfo("test-client")
            {
                AllowedGrantTypes = [GrantTypes.Ciba],
                SubjectType = SubjectTypes.Pairwise,
                SectorIdentifier = "client.example.com",
                TokenEndpointAuthMethod = authenticationMethod,
                BackChannelTokenDeliveryMode = deliveryMode,
                JwksUri = jwksUri is null ? null : new Uri(jwksUri),
                BackChannelClientNotificationEndpoint = notificationEndpoint is null ? null : new Uri(notificationEndpoint),
            });

        var error = await _validator.ValidateAsync(context);

        Assert.Equal(admitted ? null : ErrorCodes.UnauthorizedClient, error?.Error);
    }
}
