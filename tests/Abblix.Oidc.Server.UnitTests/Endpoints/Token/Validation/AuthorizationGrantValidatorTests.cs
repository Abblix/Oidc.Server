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
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Token.Grants;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Endpoints.Token.Validation;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Model;
using Abblix.Utils;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Token.Validation;

/// <summary>
/// Unit tests for <see cref="AuthorizationGrantValidator"/> verifying authorization grant validation
/// for token requests per OAuth 2.0 specification.
/// </summary>
public class AuthorizationGrantValidatorTests
{
    private readonly Mock<IAuthorizationGrantHandler> _grantHandler;
    private readonly AuthorizationGrantValidator _validator;

    public AuthorizationGrantValidatorTests()
    {
        _grantHandler = new Mock<IAuthorizationGrantHandler>(MockBehavior.Strict);
        _validator = new AuthorizationGrantValidator(_grantHandler.Object);
    }

    private static TokenValidationContext CreateContext(
        string grantType = GrantTypes.AuthorizationCode,
        Uri? redirectUri = null,
        string[]? allowedGrantTypes = null)
    {
        var tokenRequest = new TokenRequest
        {
            GrantType = grantType,
            RedirectUri = redirectUri,
        };
        var clientRequest = new ClientRequest();
        var context = new TokenValidationContext(tokenRequest, clientRequest);

        var clientInfo = new ClientInfo(TestConstants.DefaultClientId)
        {
            AllowedGrantTypes = allowedGrantTypes ?? [grantType],
        };
        context.ClientInfo = clientInfo;

        return context;
    }

    private static AuthorizedGrant CreateAuthorizedGrant(Uri? redirectUri = null)
    {
        var authSession = new AuthSession(
            Subject: "user_123",
            SessionId: "session_123",
            AuthenticationTime: DateTimeOffset.UtcNow,
            IdentityProvider: "local");

        var authContext = new AuthorizationContext(
            clientId: TestConstants.DefaultClientId,
            scope: [TestConstants.DefaultScope],
            requestedClaims: null)
        {
            RedirectUri = redirectUri,
        };

        return new AuthorizedGrant(authSession, authContext);
    }

    /// <summary>
    /// Verifies successful validation with matching redirect URIs and allowed grant type.
    /// Per OAuth 2.0, all conditions must be satisfied.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_WithValidGrant_ShouldSucceed()
    {
        // Arrange
        var redirectUri = new Uri("https://client.example.com/callback");
        var context = CreateContext(GrantTypes.AuthorizationCode, redirectUri);
        var authorizedGrant = CreateAuthorizedGrant(redirectUri);

        _grantHandler
            .Setup(h => h.AuthorizeAsync(It.IsAny<TokenRequest>(), It.IsAny<ClientInfo>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(Result<AuthorizedGrant, OidcError>.Success(authorizedGrant));

        // Act
        var error = await _validator.ValidateAsync(context, TestContext.Current.CancellationToken);

        // Assert
        Assert.Null(error);
        Assert.Same(authorizedGrant, context.AuthorizedGrant);
    }

    /// <summary>
    /// Verifies error when client not allowed to use grant type.
    /// Per OAuth 2.0, clients must be authorized for specific grant types.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_WhenGrantTypeNotAllowed_ShouldReturnError()
    {
        // Arrange
        var context = CreateContext(
            grantType: GrantTypes.AuthorizationCode,
            allowedGrantTypes: [GrantTypes.ClientCredentials]);

        // Act
        var error = await _validator.ValidateAsync(context, TestContext.Current.CancellationToken);

        // Assert
        Assert.NotNull(error);
        Assert.Equal(ErrorCodes.UnauthorizedClient, error.Error);
        Assert.Contains("grant type is not allowed", error.ErrorDescription);
        _grantHandler.VerifyNoOtherCalls();
    }

    /// <summary>
    /// Verifies error propagation from grant handler.
    /// Grant handler errors should be returned as-is.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_WhenGrantHandlerFails_ShouldReturnError()
    {
        // Arrange
        var context = CreateContext();
        var grantError = new OidcError(ErrorCodes.InvalidGrant, "Invalid authorization code");

        _grantHandler
            .Setup(h => h.AuthorizeAsync(It.IsAny<TokenRequest>(), It.IsAny<ClientInfo>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(Result<AuthorizedGrant, OidcError>.Failure(grantError));

        // Act
        var error = await _validator.ValidateAsync(context, TestContext.Current.CancellationToken);

        // Assert
        Assert.Same(grantError, error);
    }

    /// <summary>
    /// Verifies error when redirect URI doesn't match.
    /// Per OAuth 2.0, redirect URI must match between authorization and token requests.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_WithMismatchedRedirectUri_ShouldReturnError()
    {
        // Arrange
        var requestRedirectUri = new Uri("https://client.example.com/callback1");
        var grantRedirectUri = new Uri("https://client.example.com/callback2");
        var context = CreateContext(redirectUri: requestRedirectUri);
        var authorizedGrant = CreateAuthorizedGrant(grantRedirectUri);

        _grantHandler
            .Setup(h => h.AuthorizeAsync(It.IsAny<TokenRequest>(), It.IsAny<ClientInfo>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(Result<AuthorizedGrant, OidcError>.Success(authorizedGrant));

        // Act
        var error = await _validator.ValidateAsync(context, TestContext.Current.CancellationToken);

        // Assert
        Assert.NotNull(error);
        Assert.Equal(ErrorCodes.InvalidGrant, error.Error);
        Assert.Contains("redirect Uri value does not match", error.ErrorDescription);
    }

    /// <summary>
    /// Verifies successful validation when both redirect URIs are null.
    /// Null redirect URIs should match.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_WithBothRedirectUrisNull_ShouldSucceed()
    {
        // Arrange
        var context = CreateContext(redirectUri: null);
        var authorizedGrant = CreateAuthorizedGrant(redirectUri: null);

        _grantHandler
            .Setup(h => h.AuthorizeAsync(It.IsAny<TokenRequest>(), It.IsAny<ClientInfo>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(Result<AuthorizedGrant, OidcError>.Success(authorizedGrant));

        // Act
        var error = await _validator.ValidateAsync(context, TestContext.Current.CancellationToken);

        // Assert
        Assert.Null(error);
        Assert.Same(authorizedGrant, context.AuthorizedGrant);
    }

    /// <summary>
    /// Verifies grant handler is called with correct parameters.
    /// Tests data flow from context to handler.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_ShouldCallGrantHandlerWithCorrectParameters()
    {
        // Arrange
        var context = CreateContext();
        var authorizedGrant = CreateAuthorizedGrant();

        _grantHandler
            .Setup(h => h.AuthorizeAsync(context.Request, context.ClientInfo, It.IsAny<CancellationToken>()))
            .ReturnsAsync(Result<AuthorizedGrant, OidcError>.Success(authorizedGrant));

        // Act
        await _validator.ValidateAsync(context, TestContext.Current.CancellationToken);

        // Assert
        _grantHandler.Verify(h => h.AuthorizeAsync(context.Request, context.ClientInfo, It.IsAny<CancellationToken>()), Times.Once);
    }

    /// <summary>
    /// Verifies grant type check happens before grant handler call.
    /// Optimization: skip handler if grant type not allowed.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_ShouldCheckGrantTypeBeforeCallingHandler()
    {
        // Arrange
        var context = CreateContext(
            grantType: GrantTypes.RefreshToken,
            allowedGrantTypes: [GrantTypes.AuthorizationCode]);

        // Act
        await _validator.ValidateAsync(context, TestContext.Current.CancellationToken);

        // Assert
        _grantHandler.VerifyNoOtherCalls();
    }

    /// <summary>
    /// Verifies authorized grant is set in context on success.
    /// Downstream processors need access to authorized grant.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_OnSuccess_ShouldSetAuthorizedGrantInContext()
    {
        // Arrange
        var context = CreateContext();
        var authorizedGrant = CreateAuthorizedGrant();

        _grantHandler
            .Setup(h => h.AuthorizeAsync(It.IsAny<TokenRequest>(), It.IsAny<ClientInfo>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(Result<AuthorizedGrant, OidcError>.Success(authorizedGrant));

        // Act
        await _validator.ValidateAsync(context, TestContext.Current.CancellationToken);

        // Assert
        Assert.Same(authorizedGrant, context.AuthorizedGrant);
    }

    /// <summary>
    /// Verifies multiple allowed grant types.
    /// Client can be authorized for multiple grant types.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_WithMultipleAllowedGrantTypes_ShouldSucceed()
    {
        // Arrange
        var context = CreateContext(
            grantType: GrantTypes.RefreshToken,
            allowedGrantTypes:
            [
                GrantTypes.AuthorizationCode,
                GrantTypes.RefreshToken,
                GrantTypes.ClientCredentials
            ]);
        var authorizedGrant = CreateAuthorizedGrant();

        _grantHandler
            .Setup(h => h.AuthorizeAsync(It.IsAny<TokenRequest>(), It.IsAny<ClientInfo>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(Result<AuthorizedGrant, OidcError>.Success(authorizedGrant));

        // Act
        var error = await _validator.ValidateAsync(context, TestContext.Current.CancellationToken);

        // Assert
        Assert.Null(error);
    }

    /// <summary>
    /// A grant kept for a client that authenticates itself does not reach its handler for a public one.
    /// </summary>
    [Theory]
    [InlineData(ClientAuthenticationMethods.None, GrantTypes.ClientCredentials, true)]
    [InlineData(ClientAuthenticationMethods.None, GrantTypes.Password, true)]
    [InlineData(ClientAuthenticationMethods.None, GrantTypes.JwtBearer, true)]
    [InlineData(ClientAuthenticationMethods.None, GrantTypes.RefreshToken, false)]
    [InlineData(ClientAuthenticationMethods.ClientSecretBasic, GrantTypes.ClientCredentials, false)]
    [InlineData(ClientAuthenticationMethods.PrivateKeyJwt, GrantTypes.JwtBearer, false)]
    public async Task ValidateAsync_KeepsConfidentialGrantsFromAPublicClient(
        string authenticationMethod, string grantType, bool refused)
    {
        var context = CreateContext(grantType);
        context.ClientInfo.TokenEndpointAuthMethod = authenticationMethod;
        _grantHandler
            .Setup(h => h.AuthorizeAsync(It.IsAny<TokenRequest>(), It.IsAny<ClientInfo>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(CreateAuthorizedGrant());

        var error = await _validator.ValidateAsync(context, TestContext.Current.CancellationToken);

        Assert.Equal(refused ? ErrorCodes.UnauthorizedClient : null, error?.Error);
        _grantHandler.Verify(
            h => h.AuthorizeAsync(It.IsAny<TokenRequest>(), It.IsAny<ClientInfo>(), It.IsAny<CancellationToken>()),
            Times.Exactly(refused ? 0 : 1));
    }

    /// <summary>
    /// Verifies that the case of the path takes part in the comparison of redirect URIs.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_ShouldUseExactRedirectUriComparison()
    {
        // Arrange
        var requestRedirectUri = new Uri("https://client.example.com/Callback");
        var grantRedirectUri = new Uri("https://client.example.com/callback");
        var context = CreateContext(redirectUri: requestRedirectUri);
        var authorizedGrant = CreateAuthorizedGrant(grantRedirectUri);

        _grantHandler
            .Setup(h => h.AuthorizeAsync(It.IsAny<TokenRequest>(), It.IsAny<ClientInfo>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(Result<AuthorizedGrant, OidcError>.Success(authorizedGrant));

        // Act
        var error = await _validator.ValidateAsync(context, TestContext.Current.CancellationToken);

        // Assert - Path is case-sensitive
        Assert.NotNull(error);
        Assert.Equal(ErrorCodes.InvalidGrant, error.Error);
    }

    // RFC 6749 section 3.2 has the server "ignore unrecognized request parameters", and section 4.1.3 defines this one
    // for an authorization code
    [Theory]
    [InlineData(GrantTypes.TokenExchange)]
    [InlineData(GrantTypes.RefreshToken)]
    [InlineData(GrantTypes.ClientCredentials)]
    [InlineData(GrantTypes.Password)]
    [InlineData(GrantTypes.JwtBearer)]
    [InlineData(GrantTypes.DeviceAuthorization)]
    [InlineData(GrantTypes.Ciba)]
    [InlineData(HostsGrantType)]
    public async Task ARedirectUriForAGrantWithoutOne_IsIgnored(string grantType)
    {
        var context = CreateContext(grantType, redirectUri: new Uri("https://client.example.com/callback"));
        var authorizedGrant = CreateAuthorizedGrant(redirectUri: null);
        SetupGrant(authorizedGrant);

        var error = await _validator.ValidateAsync(context, TestContext.Current.CancellationToken);

        Assert.Null(error);
        Assert.Same(authorizedGrant, context.AuthorizedGrant);
    }

    // The grant decides, so a host's own grant type redeeming a code is held to the URI too
    [Theory]
    [InlineData(GrantTypes.AuthorizationCode, "https://client.example.com/another")]
    [InlineData(GrantTypes.AuthorizationCode, "https://CLIENT.example.com/callback")]
    [InlineData(GrantTypes.AuthorizationCode, "https://client.example.com:443/callback")]
    [InlineData(GrantTypes.AuthorizationCode, "https://user@client.example.com/callback")]
    [InlineData(GrantTypes.AuthorizationCode, "https://client.example.com/callback#part")]
    [InlineData(GrantTypes.AuthorizationCode, null)]
    [InlineData("Authorization_Code", "https://client.example.com/another")]
    [InlineData(HostsGrantType, "https://client.example.com/another")]
    public async Task AGrantWithARedirectUri_IsRedeemedOnlyWithIt(string grantType, string? sent)
    {
        var context = CreateContext(grantType, redirectUri: sent is null ? null : new Uri(sent));
        SetupGrant(CreateAuthorizedGrant(new Uri("https://client.example.com/callback")));

        var error = await _validator.ValidateAsync(context, TestContext.Current.CancellationToken);

        Assert.Equal(ErrorCodes.InvalidGrant, error?.Error);
    }

    [Fact]
    public async Task ACodeWithoutARedirectUri_IsRefusedOne()
    {
        var context = CreateContext(redirectUri: new Uri("https://client.example.com/callback"));
        SetupGrant(CreateAuthorizedGrant(redirectUri: null));

        var error = await _validator.ValidateAsync(context, TestContext.Current.CancellationToken);

        Assert.Equal(ErrorCodes.InvalidGrant, error?.Error);
    }

    private const string HostsGrantType = "urn:example:params:oauth:grant-type:hosts-own";

    private void SetupGrant(AuthorizedGrant grant) => _grantHandler
        .Setup(h => h.AuthorizeAsync(It.IsAny<TokenRequest>(), It.IsAny<ClientInfo>(), It.IsAny<CancellationToken>()))
        .ReturnsAsync((Result<AuthorizedGrant, OidcError>)grant);

    // A pairwise client is given an end user's identifier only through a URI or a key within its sector, so a grant that
    // names one and has neither is closed to it before the grant handler consumes anything
    [Theory]
    [InlineData(GrantTypes.Ciba)]
    [InlineData(GrantTypes.TokenExchange)]
    [InlineData(GrantTypes.Password)]
    [InlineData(GrantTypes.JwtBearer)]
    public async Task APairwiseClientWhoseSectorIsNotProvenForTheGrant_IsRefusedBeforeTheGrantHandler(string grantType)
    {
        var context = CreateContext(grantType);
        context.ClientInfo = context.ClientInfo with
        {
            SubjectType = SubjectTypes.Pairwise,
            SectorIdentifier = "client.example.com",
            RedirectUris = [new Uri("https://client.example.com/cb")],
            TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretPost,
        };

        var error = await _validator.ValidateAsync(context, TestContext.Current.CancellationToken);

        Assert.Equal(ErrorCodes.UnauthorizedClient, error?.Error);
        _grantHandler.Verify(
            h => h.AuthorizeAsync(
                It.IsAny<TokenRequest>(), It.IsAny<ClientInfo>(), It.IsAny<CancellationToken>()),
            Times.Never);
    }

    [Theory]
    [InlineData(GrantTypes.AuthorizationCode, ClientAuthenticationMethods.ClientSecretPost)]
    [InlineData(GrantTypes.RefreshToken, ClientAuthenticationMethods.ClientSecretPost)]
    [InlineData(GrantTypes.ClientCredentials, ClientAuthenticationMethods.ClientSecretPost)]
    [InlineData(GrantTypes.TokenExchange, ClientAuthenticationMethods.PrivateKeyJwt)]
    public async Task APairwiseClientWithItsSectorProvenForTheGrant_ReachesTheGrantHandler(
        string grantType, string method)
    {
        var context = CreateContext(grantType);
        context.ClientInfo = context.ClientInfo with
        {
            SubjectType = SubjectTypes.Pairwise,
            SectorIdentifier = "client.example.com",
            RedirectUris = [new Uri("https://client.example.com/cb")],
            TokenEndpointAuthMethod = method,
            JwksUri = new Uri("https://client.example.com/keys"),
        };
        _grantHandler
            .Setup(h => h.AuthorizeAsync(It.IsAny<TokenRequest>(), It.IsAny<ClientInfo>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync((Result<AuthorizedGrant, OidcError>)CreateAuthorizedGrant());

        var error = await _validator.ValidateAsync(context, TestContext.Current.CancellationToken);

        Assert.NotEqual(ErrorCodes.UnauthorizedClient, error?.Error);
    }

    // The identifier a code names is sealed for the client at redemption, so the code is redeemed only when it was delivered
    // to a redirect URI the client holds
    [Theory]
    [InlineData(SubjectTypes.Pairwise, "https://client.example.com/cb", null)]
    [InlineData(SubjectTypes.Pairwise, "https://own.example.org/cb", ErrorCodes.InvalidGrant)]
    [InlineData(SubjectTypes.Pairwise, "https://CLIENT.example.com/cb", ErrorCodes.InvalidGrant)]
    [InlineData(SubjectTypes.Public, "https://own.example.org/cb", null)]
    public async Task ACodeDeliveredToAURI_IsRedeemedByAPairwiseClientOnlyWhileItHoldsIt(
        string subjectType, string deliveredTo, string? refusal)
    {
        var context = CreateContext(redirectUri: new Uri(deliveredTo));
        context.ClientInfo = context.ClientInfo with
        {
            SubjectType = subjectType,
            SectorIdentifier = "client.example.com",
            RedirectUris = [new Uri("https://client.example.com/cb")],
            TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretPost,
        };
        _grantHandler
            .Setup(h => h.AuthorizeAsync(It.IsAny<TokenRequest>(), It.IsAny<ClientInfo>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync((Result<AuthorizedGrant, OidcError>)CreateAuthorizedGrant(new Uri(deliveredTo)));

        var error = await _validator.ValidateAsync(context, TestContext.Current.CancellationToken);

        Assert.Equal(refusal, error?.Error);
        if (refusal is null)
            Assert.Equal(new Uri(deliveredTo), context.AuthorizedGrant.Context.RedirectUri);
    }
}
