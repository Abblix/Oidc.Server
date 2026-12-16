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
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Model;
using Abblix.Utils;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Token.Validation;

public class AuthorizationGrantValidatorTests
{
    private readonly Mock<IAuthorizationGrantHandler> _grantHandler;
    private readonly AuthorizationGrantValidator _validator;

    public AuthorizationGrantValidatorTests()
    {
        _grantHandler = new Mock<IAuthorizationGrantHandler>(MockBehavior.Strict);
        _grantHandler.Setup(h => h.GrantTypesSupported).Returns(SupportedGrantTypes);
        _validator = new AuthorizationGrantValidator(_grantHandler.Object);
    }

    private static readonly string[] SupportedGrantTypes =
    [
        GrantTypes.AuthorizationCode,
        GrantTypes.RefreshToken,
        GrantTypes.ClientCredentials,
        GrantTypes.Password,
        GrantTypes.JwtBearer,
        GrantTypes.Ciba,
        GrantTypes.TokenExchange,
    ];

    // OAuth 2.1 (draft-ietf-oauth-v2-1-17) section 3.2.4: "The authorization grant type is not supported by the
    // authorization server" is unsupported_grant_type, allowed or not; a type differing only in case is another type
    [Theory]
    [InlineData("urn:example:unknown", true)]
    [InlineData("urn:example:unknown", false)]
    [InlineData("Authorization_Code", false)]
    public async Task AGrantTypeNoHandlerServes_IsUnsupportedWhateverTheClientMayUse(string grantType, bool clientMayUseIt)
    {
        var context = CreateContext(
            grantType,
            allowedGrantTypes: clientMayUseIt ? [grantType] : [GrantTypes.AuthorizationCode]);

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context, TestContext.Current.CancellationToken);

        Assert.Equal(ErrorCodes.UnsupportedGrantType, error?.Error);
        _grantHandler.VerifyGet(h => h.GrantTypesSupported);
        _grantHandler.VerifyNoOtherCalls();
    }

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

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context, TestContext.Current.CancellationToken);

        Assert.Equal(ErrorCodes.UnauthorizedClient, error?.Error);
        _grantHandler.Verify(
            h => h.AuthorizeAsync(
                It.IsAny<TenantDefinition>(), It.IsAny<TokenRequest>(), It.IsAny<ClientInfo>(),
                It.IsAny<IClientInfoProvider>(), It.IsAny<CancellationToken>()),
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
            .Setup(h => h.AuthorizeAsync(TestTenant.Matched, It.IsAny<TokenRequest>(), It.IsAny<ClientInfo>(), It.IsAny<IClientInfoProvider>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync((Result<AuthorizedGrant, OidcError>)CreateAuthorizedGrant());

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context, TestContext.Current.CancellationToken);

        Assert.NotEqual(ErrorCodes.UnauthorizedClient, error?.Error);
    }

    // The identifier a code names is sealed for the client at redemption, so the code is redeemed only when it was delivered
    // to a redirect URI the client holds
    [Theory]
    [InlineData(SubjectTypes.Pairwise, "https://client.example.com/cb", null)]
    [InlineData(SubjectTypes.Pairwise, "https://own.example.org/cb", ErrorCodes.InvalidGrant)]
    [InlineData(SubjectTypes.Public, "https://own.example.org/cb", null)]
    public async Task ACodeDeliveredToAURI_IsRedeemedByAPairwiseClientOnlyWhileItHoldsIt(
        string subjectType, string deliveredTo, string? refusal)
    {
        var context = CreateContext();
        context.ClientInfo = context.ClientInfo with
        {
            SubjectType = subjectType,
            SectorIdentifier = "client.example.com",
            RedirectUris = [new Uri("https://client.example.com/cb")],
            TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretPost,
        };
        _grantHandler
            .Setup(h => h.AuthorizeAsync(TestTenant.Matched, It.IsAny<TokenRequest>(), It.IsAny<ClientInfo>(), It.IsAny<IClientInfoProvider>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync((Result<AuthorizedGrant, OidcError>)CreateAuthorizedGrant(new Uri(deliveredTo)));

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context, TestContext.Current.CancellationToken);

        Assert.Equal(refusal, error?.Error);
        if (refusal is null)
            Assert.Equal(new Uri(deliveredTo), context.AuthorizedGrant.Context.RedirectUri);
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
        var context = new TokenValidationContext(tokenRequest, clientRequest) { Clients = Mock.Of<IClientInfoProvider>() };

        var clientInfo = new ClientInfo(TestConstants.DefaultClientId)
        {
            AllowedGrantTypes = allowedGrantTypes ?? [grantType],
        };
        context.ClientInfo = clientInfo;

        return context;
    }

    // A grant starting from the client alone builds its context from the request's scope
    [Theory]
    [InlineData(GrantTypes.ClientCredentials)]
    [InlineData(GrantTypes.Password)]
    [InlineData(GrantTypes.JwtBearer)]
    public async Task ARequestNamingNoScope_ReachesItsHandlerWithTheClientsDefault(string grantType)
    {
        var context = new TokenValidationContext(new TokenRequest { GrantType = grantType, Scope = [] }, new ClientRequest())
        {
            Clients = Mock.Of<IClientInfoProvider>(),
            ClientInfo = new ClientInfo(TestConstants.DefaultClientId)
            {
                AllowedGrantTypes = [grantType],
                DefaultScope = ["read"],
            },
        };
        TokenRequest? handed = null;
        _grantHandler
            .Setup(h => h.AuthorizeAsync(TestTenant.Matched, It.IsAny<TokenRequest>(), It.IsAny<ClientInfo>(), It.IsAny<IClientInfoProvider>(), It.IsAny<CancellationToken>()))
            .Callback<TenantDefinition, TokenRequest, ClientInfo, IClientInfoProvider, CancellationToken>((_, request, _, _, _) => handed = request)
            .ReturnsAsync((Result<AuthorizedGrant, OidcError>)CreateAuthorizedGrant());

        await _validator.ValidateAsync(SingleIssuer.Tenant, context, TestContext.Current.CancellationToken);

        Assert.Equal("read", Assert.Single(handed?.Scope ?? []));
    }

    private static AuthorizedGrant CreateAuthorizedGrant(Uri? redirectUri = null)
    {
        var authSession = new AuthSession(
            Subject: "user_123",
            SessionId: "session_123",
            AuthenticationTime: TimeProvider.System.GetUtcNow(),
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

    [Fact]
    public async Task ValidateAsync_WithValidGrant_ShouldSucceed()
    {
        var redirectUri = new Uri("https://client.example.com/callback");
        var context = CreateContext(GrantTypes.AuthorizationCode, redirectUri);
        var authorizedGrant = CreateAuthorizedGrant(redirectUri);

        _grantHandler
            .Setup(h => h.AuthorizeAsync(TestTenant.Matched, It.IsAny<TokenRequest>(), It.IsAny<ClientInfo>(), It.IsAny<IClientInfoProvider>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync((Result<AuthorizedGrant, OidcError>)(authorizedGrant));

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context, TestContext.Current.CancellationToken);

        Assert.Null(error);
        Assert.Same(authorizedGrant, context.AuthorizedGrant);
    }

    [Fact]
    public async Task ValidateAsync_WhenGrantTypeNotAllowed_ShouldReturnError()
    {
        var context = CreateContext(
            grantType: GrantTypes.AuthorizationCode,
            allowedGrantTypes: [GrantTypes.ClientCredentials]);

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context, TestContext.Current.CancellationToken);

        Assert.NotNull(error);
        Assert.Equal(ErrorCodes.UnauthorizedClient, error.Error);
        Assert.Contains("grant type is not allowed", error.ErrorDescription);
        _grantHandler.VerifyGet(h => h.GrantTypesSupported);
        _grantHandler.VerifyNoOtherCalls();
    }

    // RFC 6749 section 4.4.2: for the client credentials grant "The client MUST authenticate", so a public client is
    // refused a grant kept for confidential clients with unauthorized_client, before its handler is reached
    [Theory]
    [InlineData(GrantTypes.ClientCredentials)]
    [InlineData(GrantTypes.Password)]
    [InlineData(GrantTypes.JwtBearer)]
    [InlineData(GrantTypes.Ciba)]
    public async Task APublicClient_IsRefusedAGrantKeptForConfidentialClients(string grantType)
    {
        var context = CreateContext(grantType);
        context.ClientInfo.TokenEndpointAuthMethod = ClientAuthenticationMethods.None;

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context, TestContext.Current.CancellationToken);

        Assert.NotNull(error);
        Assert.Equal(ErrorCodes.UnauthorizedClient, error.Error);
        _grantHandler.VerifyGet(h => h.GrantTypesSupported);
        _grantHandler.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task ValidateAsync_WhenGrantHandlerFails_ShouldReturnError()
    {
        var context = CreateContext();
        var grantError = new OidcError(ErrorCodes.InvalidGrant, "Invalid authorization code");

        _grantHandler
            .Setup(h => h.AuthorizeAsync(TestTenant.Matched, It.IsAny<TokenRequest>(), It.IsAny<ClientInfo>(), It.IsAny<IClientInfoProvider>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync((Result<AuthorizedGrant, OidcError>)(grantError));

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context, TestContext.Current.CancellationToken);

        Assert.Same(grantError, error);
    }

    [Fact]
    public async Task ValidateAsync_ShouldCallGrantHandlerWithCorrectParameters()
    {
        var context = CreateContext();
        var authorizedGrant = CreateAuthorizedGrant();

        _grantHandler
            .Setup(h => h.AuthorizeAsync(TestTenant.Matched, context.Request, context.ClientInfo, It.IsAny<IClientInfoProvider>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync((Result<AuthorizedGrant, OidcError>)(authorizedGrant));

        await _validator.ValidateAsync(SingleIssuer.Tenant, context, TestContext.Current.CancellationToken);

        _grantHandler.Verify(h => h.AuthorizeAsync(TestTenant.Matched, context.Request, context.ClientInfo, It.IsAny<IClientInfoProvider>(), It.IsAny<CancellationToken>()), Times.Once);
    }

    [Fact]
    public async Task ValidateAsync_ShouldCheckGrantTypeBeforeCallingHandler()
    {
        var context = CreateContext(
            grantType: GrantTypes.RefreshToken,
            allowedGrantTypes: [GrantTypes.AuthorizationCode]);

        await _validator.ValidateAsync(SingleIssuer.Tenant, context, TestContext.Current.CancellationToken);

        _grantHandler.VerifyGet(h => h.GrantTypesSupported);
        _grantHandler.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task ValidateAsync_OnSuccess_ShouldSetAuthorizedGrantInContext()
    {
        var context = CreateContext();
        var authorizedGrant = CreateAuthorizedGrant();

        _grantHandler
            .Setup(h => h.AuthorizeAsync(TestTenant.Matched, It.IsAny<TokenRequest>(), It.IsAny<ClientInfo>(), It.IsAny<IClientInfoProvider>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync((Result<AuthorizedGrant, OidcError>)(authorizedGrant));

        await _validator.ValidateAsync(SingleIssuer.Tenant, context, TestContext.Current.CancellationToken);

        Assert.Same(authorizedGrant, context.AuthorizedGrant);
    }

    [Fact]
    public async Task ValidateAsync_WithMultipleAllowedGrantTypes_ShouldSucceed()
    {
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
            .Setup(h => h.AuthorizeAsync(TestTenant.Matched, It.IsAny<TokenRequest>(), It.IsAny<ClientInfo>(), It.IsAny<IClientInfoProvider>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync((Result<AuthorizedGrant, OidcError>)(authorizedGrant));

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context, TestContext.Current.CancellationToken);

        Assert.Null(error);
    }

    // RFC 6749 section 4.1.3 asks for redirect_uri only on the authorization code grant, and section 3.2 has the server
    // "ignore unrecognized request parameters", so a grant with no authorization step carrying one is served
    [Theory]
    [InlineData(GrantTypes.TokenExchange)]
    [InlineData(GrantTypes.RefreshToken)]
    [InlineData(GrantTypes.ClientCredentials)]
    public async Task ARedirectUriOnAGrantWithoutAnAuthorizationStep_IsIgnored(string grantType)
    {
        var context = CreateContext(grantType, redirectUri: new Uri("https://client.example.com/callback"));
        var authorizedGrant = CreateAuthorizedGrant(redirectUri: null);

        _grantHandler
            .Setup(h => h.AuthorizeAsync(TestTenant.Matched, It.IsAny<TokenRequest>(), It.IsAny<ClientInfo>(), It.IsAny<IClientInfoProvider>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync((Result<AuthorizedGrant, OidcError>)authorizedGrant);

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context, TestContext.Current.CancellationToken);

        Assert.Null(error);
        Assert.Same(authorizedGrant, context.AuthorizedGrant);
    }
}
