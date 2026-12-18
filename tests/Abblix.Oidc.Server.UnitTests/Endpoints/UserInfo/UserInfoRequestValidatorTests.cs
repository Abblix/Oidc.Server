// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Linq;
using System;
using System.Net.Http.Headers;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Endpoints.UserInfo;
using Abblix.Oidc.Server.Endpoints.UserInfo.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.Tokens;
using Abblix.Oidc.Server.Features.Tokens.Validation;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Abblix.Utils;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.UserInfo;

public class UserInfoRequestValidatorTests
{
    // RFC 9449 section 7.1 has the challenge name the algorithms a new proof may use: once the token names its client,
    // those of the client's profile, and none for FAPI 1.0 Advanced, which refuses DPoP
    [Theory]
    [InlineData(ClientSecurityProfile.Fapi2, new[] { SigningAlgorithms.ES256, SigningAlgorithms.PS256 })]
    [InlineData(ClientSecurityProfile.Fapi1Advanced, new string[0])]
    public async Task ARefusalAfterTheClientIsKnown_NamesItsDPoPAlgorithms(ClientSecurityProfile profile, string[] expected)
    {
        var token = new JsonWebToken
        {
            Header = { Type = JsonWebTokenTypes.AccessToken },
            Payload = { ClientId = TestConstants.DefaultClientId },
        };
        var jwtValidator = new Mock<IAuthServiceJwtValidator>();
        jwtValidator
            .Setup(v => v.ValidateAsync(It.IsAny<TenantDefinition>(), null, It.IsAny<IClientInfoProvider>(), "token", It.IsAny<TokenTypePolicy>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(token);
        var clients = new Mock<IClientInfoProvider>();
        clients
            .Setup(p => p.FindClientAsync(It.IsAny<TenantDefinition>(), TestConstants.DefaultClientId))
            .ReturnsAsync(new ClientInfo(TestConstants.DefaultClientId) { SecurityProfile = profile });
        var dpop = new Mock<IDPoPUserInfoValidator>();
        dpop
            .Setup(v => v.ValidateAsync(It.IsAny<TenantDefinition>(), It.IsAny<ClientInfo?>(), It.IsAny<ClientRequest>(), token, "token"))
            .ReturnsAsync(new OidcError(ErrorCodes.InvalidToken, "DPoP-bound access token must be presented via the DPoP scheme."));
        var validator = new UserInfoRequestValidator(
            jwtValidator.Object,
            Mock.Of<IAccessTokenService>(),
            clients.Object,
            dpop.Object,
            Mock.Of<IMtlsUserInfoValidator>());

        var result = await validator.ValidateAsync(
            SingleIssuer.Tenant,
            new UserInfoRequest(),
            new ClientRequest { AuthorizationHeaderLines = [new AuthenticationHeaderValue(TokenTypes.Bearer, "token").ToString()] });

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(expected, error.DPoPAlgorithmsAdmitted!.Order(StringComparer.Ordinal));
    }

    private readonly Mock<IAuthServiceJwtValidator> _jwtValidator;
    private readonly Mock<IAccessTokenService> _accessTokenService;
    private readonly Mock<IClientInfoProvider> _clientInfoProvider;
    private readonly Mock<IDPoPUserInfoValidator> _dpopValidator;
    private readonly Mock<IMtlsUserInfoValidator> _mtlsValidator;
    private readonly UserInfoRequestValidator _validator;

    public UserInfoRequestValidatorTests()
    {
        _jwtValidator = new Mock<IAuthServiceJwtValidator>(MockBehavior.Strict);
        _accessTokenService = new Mock<IAccessTokenService>(MockBehavior.Strict);
        _clientInfoProvider = new Mock<IClientInfoProvider>(MockBehavior.Strict);
        _dpopValidator = new Mock<IDPoPUserInfoValidator>(MockBehavior.Strict);
        _dpopValidator
            .Setup(v => v.ValidateAsync(
                TestTenant.Matched, It.IsNotNull<ClientInfo>(), It.IsAny<ClientRequest>(), It.IsAny<JsonWebToken>(),
                It.IsAny<string>()))
            .ReturnsAsync((OidcError?)null);
        _mtlsValidator = new Mock<IMtlsUserInfoValidator>(MockBehavior.Strict);
        _mtlsValidator
            .Setup(v => v.Validate(It.IsAny<ClientRequest>(), It.IsAny<JsonWebToken>()))
            .Returns((OidcError?)null);

        _validator = new UserInfoRequestValidator(
            _jwtValidator.Object,
            _accessTokenService.Object,
            _clientInfoProvider.Object,
            _dpopValidator.Object,
            _mtlsValidator.Object);
    }

    private static UserInfoRequest CreateUserInfoRequest(string? inForm = null)
    {
        return new UserInfoRequest
        {
            AccessTokenInForm = inForm,
        };
    }

    private static ClientRequest CreateClientRequest(
        string? clientId = null,
        AuthenticationHeaderValue? authHeader = null)
    {
        return new ClientRequest
        {
            ClientId = clientId,
            AuthorizationHeaderLines = authHeader is { } header ? [header.ToString()] : null,
        };
    }

    private static JsonWebToken CreateValidAccessToken(string clientId = TestConstants.DefaultClientId)
    {
        var token = new JsonWebToken();
        token.Header.Type = JsonWebTokenTypes.AccessToken;
        token.Payload.ClientId = clientId;
        token.Payload.Subject = "user_123";
        token.Payload.JwtId = "jwt_id_123";
        return token;
    }

    private static AuthSession CreateAuthSession(string subject = "user_123")
    {
        return new AuthSession(
            Subject: subject,
            SessionId: "session_123",
            AuthenticationTime: TimeProvider.System.GetUtcNow(),
            IdentityProvider: "local");
    }

    private static AuthorizationContext CreateAuthContext(string clientId = TestConstants.DefaultClientId)
    {
        return new AuthorizationContext(
            clientId: clientId,
            scope: [TestConstants.DefaultScope, Scopes.Profile],
            requestedClaims: null);
    }

    public static TheoryData<string> SupportedSchemesInAnyCase() =>
    [
        TokenTypes.Bearer,
        TokenTypes.Bearer.ToLowerInvariant(),
        TokenTypes.DPoP,
        TokenTypes.DPoP.ToLowerInvariant(),
        TokenTypes.DPoP.ToUpperInvariant(),
    ];

    // RFC 9110 section 11.1 identifies the scheme by a case-insensitive token
    [Theory]
    [MemberData(nameof(SupportedSchemesInAnyCase))]
    public async Task ValidateAsync_WithValidTokenInHeader_ShouldReturnValidRequest(string scheme)
    {
        var userInfoRequest = CreateUserInfoRequest();
        var authHeader = new AuthenticationHeaderValue(scheme, "valid_token_123");
        var clientRequest = CreateClientRequest(authHeader: authHeader);

        var accessToken = CreateValidAccessToken();
        var authSession = CreateAuthSession();
        var authContext = CreateAuthContext();
        var clientInfo = new ClientInfo(TestConstants.DefaultClientId);

        _jwtValidator
            .Setup(v => v.ValidateAsync(
                TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), "valid_token_123",
                It.IsAny<TokenTypePolicy>(), It.Is<ValidationOptions>(o => (o & ~ValidationOptions.ValidateAudience) != 0)))
            .ReturnsAsync(accessToken);

        _accessTokenService
            .Setup(s => s.AuthenticateByAccessTokenAsync(TestTenant.Matched, accessToken, It.IsAny<ClientInfo>()))
            .ReturnsAsync((Result<AuthorizedGrant, OidcError>)new AuthorizedGrant(authSession, authContext));

        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, TestConstants.DefaultClientId))
            .ReturnsAsync(clientInfo);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, userInfoRequest, clientRequest);

        Assert.True(result.TryGetSuccess(out var validRequest));
        Assert.Same(userInfoRequest, validRequest.Model);
        Assert.Same(authSession, validRequest.AuthSession);
        Assert.Same(authContext, validRequest.AuthContext);
        Assert.Same(clientInfo, validRequest.ClientInfo);
    }

    [Fact]
    public async Task ValidateAsync_WithValidTokenInParameter_ShouldReturnValidRequest()
    {
        var userInfoRequest = CreateUserInfoRequest("valid_token_123");
        var clientRequest = CreateClientRequest();

        var accessToken = CreateValidAccessToken();
        var authSession = CreateAuthSession();
        var authContext = CreateAuthContext();
        var clientInfo = new ClientInfo(TestConstants.DefaultClientId);

        _jwtValidator
            .Setup(v => v.ValidateAsync(
                TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), "valid_token_123",
                It.IsAny<TokenTypePolicy>(), It.Is<ValidationOptions>(o => (o & ~ValidationOptions.ValidateAudience) != 0)))
            .ReturnsAsync(accessToken);

        _accessTokenService
            .Setup(s => s.AuthenticateByAccessTokenAsync(TestTenant.Matched, accessToken, It.IsAny<ClientInfo>()))
            .ReturnsAsync((Result<AuthorizedGrant, OidcError>)new AuthorizedGrant(authSession, authContext));

        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, TestConstants.DefaultClientId))
            .ReturnsAsync(clientInfo);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, userInfoRequest, clientRequest);

        Assert.True(result.TryGetSuccess(out var validRequest));
        Assert.Same(userInfoRequest, validRequest.Model);
    }

    // RFC 6750 section 3.1: a request lacking authentication information, an unsupported method included, "SHOULD NOT
    // include an error code or other error information", so an unknown scheme gets the bare challenge
    [Fact]
    public async Task ValidateAsync_WithUnsupportedScheme_IsAnsweredAsMissingAuthentication()
    {
        var userInfoRequest = CreateUserInfoRequest();
        var authHeader = new AuthenticationHeaderValue(TokenTypes.Basic, "credentials");
        var clientRequest = CreateClientRequest(authHeader: authHeader);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, userInfoRequest, clientRequest);

        Assert.True(result.TryGetFailure(out var error));
        Assert.IsType<MissingAuthenticationError>(error);
    }

    // RFC 6750 section 3.1: "uses more than one method for including an access token" is invalid_request, and a
    // header of an unsupported scheme counts too: the request carries a token, so it is owed no bare challenge
    [Theory]
    [InlineData(TokenTypes.Bearer)]
    [InlineData(TokenTypes.Basic)]
    public async Task ValidateAsync_WithTokenInHeaderAndParameter_IsInvalidRequest(string scheme)
    {
        var userInfoRequest = CreateUserInfoRequest("token_in_param");
        var authHeader = new AuthenticationHeaderValue(scheme, "token_in_header");
        var clientRequest = CreateClientRequest(authHeader: authHeader);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, userInfoRequest, clientRequest);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
    }

    [Fact]
    public async Task ValidateAsync_WithNoToken_ShouldReturnError()
    {
        var userInfoRequest = CreateUserInfoRequest();
        var clientRequest = CreateClientRequest();

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, userInfoRequest, clientRequest);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidToken, error.Error);
        Assert.Contains("none of them specified", error.ErrorDescription);
    }

    // RFC 6750 section 2.1 gives the credentials as "Bearer" 1*SP b64token, so a scheme without a token is a malformed
    // request, which section 3.1 answers with invalid_request
    [Theory]
    [InlineData(TokenTypes.Bearer)]
    [InlineData(TokenTypes.DPoP)]
    public async Task ValidateAsync_WithSchemeButNoToken_IsInvalidRequest(string scheme)
    {
        var userInfoRequest = CreateUserInfoRequest();
        var authHeader = new AuthenticationHeaderValue(scheme, null);
        var clientRequest = CreateClientRequest(authHeader: authHeader);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, userInfoRequest, clientRequest);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
    }

    [Fact]
    public async Task ValidateAsync_WithInvalidJwt_ShouldReturnError()
    {
        var userInfoRequest = CreateUserInfoRequest("invalid_token");
        var clientRequest = CreateClientRequest();

        var validationError = new JwtValidationError(
            JwtError.InvalidToken,
            "Token is expired");

        _jwtValidator
            .Setup(v => v.ValidateAsync(
                TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), "invalid_token",
                It.IsAny<TokenTypePolicy>(), It.Is<ValidationOptions>(o => (o & ~ValidationOptions.ValidateAudience) != 0)))
            .ReturnsAsync(validationError);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, userInfoRequest, clientRequest);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidToken, error.Error);
        Assert.Equal("Token is expired", error.ErrorDescription);
    }

    // RFC 9068 section 4: the resource server "MUST verify that the 'typ' header value is 'at+jwt' or
    // 'application/at+jwt' and reject tokens carrying any other value"
    [Fact]
    public async Task ValidateAsync_TokenOfAnotherType_IsRejected()
    {
        var userInfoRequest = CreateUserInfoRequest("id_token_value");
        var clientRequest = CreateClientRequest();

        _jwtValidator
            .Setup(v => v.ValidateAsync(
                TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), "id_token_value",
                TokenTypesArg.Is(TokenTypePolicy.Exactly(JsonWebTokenTypes.AccessToken)),
                It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new JwtValidationError(JwtError.InvalidTokenType, "an ID token"));

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, userInfoRequest, clientRequest);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidToken, error.Error);
    }

    [Fact]
    public async Task ValidateAsync_WithClientNotFound_ShouldReturnError()
    {
        var userInfoRequest = CreateUserInfoRequest("valid_token");
        var clientRequest = CreateClientRequest();

        var accessToken = CreateValidAccessToken("unknown_client");
        var authSession = CreateAuthSession();
        var authContext = CreateAuthContext("unknown_client");

        _jwtValidator
            .Setup(v => v.ValidateAsync(
                TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), "valid_token",
                It.IsAny<TokenTypePolicy>(), It.Is<ValidationOptions>(o => (o & ~ValidationOptions.ValidateAudience) != 0)))
            .ReturnsAsync(accessToken);

        _accessTokenService
            .Setup(s => s.AuthenticateByAccessTokenAsync(TestTenant.Matched, accessToken, It.IsAny<ClientInfo>()))
            .ReturnsAsync((Result<AuthorizedGrant, OidcError>)new AuthorizedGrant(authSession, authContext));

        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, "unknown_client"))
            .ReturnsAsync(ClientAbsence.Unknown);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, userInfoRequest, clientRequest);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidToken, error.Error);
        Assert.Contains("'unknown_client' is not found", error.ErrorDescription);
    }

    // The endpoint is a protected resource (OpenID Connect Core 1.0 section 1.2), so RFC 9068 section 4 has it validate
    // the aud claim, or a token minted for another resource would open it
    [Fact]
    public async Task ValidateAsync_ShouldValidateJwtWithAudienceCheck()
    {
        var userInfoRequest = CreateUserInfoRequest("token_123");
        var clientRequest = CreateClientRequest();

        var accessToken = CreateValidAccessToken();
        var authSession = CreateAuthSession();
        var authContext = CreateAuthContext();
        var clientInfo = new ClientInfo(TestConstants.DefaultClientId);

        ValidationOptions? capturedOptions = null;
        _jwtValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), "token_123", It.IsAny<TokenTypePolicy>(), It.IsAny<ValidationOptions>()))
            .Callback(new Action<TenantDefinition, ClientInfo?, IClientInfoProvider, string, TokenTypePolicy, ValidationOptions>((_, _, _, _, _, options) => capturedOptions = options))
            .ReturnsAsync(accessToken);

        _accessTokenService
            .Setup(s => s.AuthenticateByAccessTokenAsync(TestTenant.Matched, accessToken, It.IsAny<ClientInfo>()))
            .ReturnsAsync((Result<AuthorizedGrant, OidcError>)new AuthorizedGrant(authSession, authContext));

        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, TestConstants.DefaultClientId))
            .ReturnsAsync(clientInfo);

        await _validator.ValidateAsync(SingleIssuer.Tenant, userInfoRequest, clientRequest);

        Assert.NotNull(capturedOptions);
        Assert.Equal(
            ValidationOptions.RequireValidAudience,
            capturedOptions.Value & ValidationOptions.RequireValidAudience);
    }

    private ClientInfo ArrangeValidTokenOfClient(
        string rawToken,
        ClientSecurityProfile? clientProfile,
        AuthorizationContext? authContext = null)
    {
        var accessToken = CreateValidAccessToken();
        var clientInfo = new ClientInfo(TestConstants.DefaultClientId) { SecurityProfile = clientProfile };

        _jwtValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, null, It.IsAny<IClientInfoProvider>(), rawToken, It.IsAny<TokenTypePolicy>(), It.IsAny<ValidationOptions>()))
            .ReturnsAsync(accessToken);

        _accessTokenService
            .Setup(s => s.AuthenticateByAccessTokenAsync(TestTenant.Matched, accessToken, It.IsAny<ClientInfo>()))
            .ReturnsAsync((Result<AuthorizedGrant, OidcError>)new AuthorizedGrant(
                CreateAuthSession(), authContext ?? CreateAuthContext()));

        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, TestConstants.DefaultClientId))
            .ReturnsAsync(clientInfo);

        return clientInfo;
    }

    // FAPI 2.0 forbids only the query, so the token is still accepted in the form-encoded body of RFC 6750 section 2.2
    [Fact]
    public async Task ValidateAsync_TokenInForm_UnderFapi2Deployment_IsAccepted()
    {
        var clientInfo = ArrangeValidTokenOfClient("valid_token_123", clientProfile: null);
        var tenant = new TestIssuer { DefaultSecurityProfile = ClientSecurityProfile.Fapi2 }.ToTenant();

        var result = await _validator.ValidateAsync(
            tenant, CreateUserInfoRequest(inForm: "valid_token_123"), CreateClientRequest());

        Assert.True(result.TryGetSuccess(out var validRequest));
        Assert.Same(clientInfo, validRequest.ClientInfo);
    }

    [Fact]
    public async Task ValidateAsync_TokenInHeader_OfFapi2Client_IsAccepted()
    {
        var clientInfo = ArrangeValidTokenOfClient("valid_token_123", ClientSecurityProfile.Fapi2);
        var clientRequest = CreateClientRequest(
            authHeader: new AuthenticationHeaderValue(TokenTypes.Bearer, "valid_token_123"));

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, CreateUserInfoRequest(), clientRequest);

        Assert.True(result.TryGetSuccess(out var validRequest));
        Assert.Same(clientInfo, validRequest.ClientInfo);
    }

    // OpenID Connect Core 1.0 section 5.3 has UserInfo take a token "obtained through OpenID Connect Authentication",
    // one with the openid scope, and FAPI 2.0 section 5.3.4 has an insufficient one refused as insufficient_scope
    [Fact]
    public async Task ValidateAsync_TokenWithoutOpenIdScope_IsInsufficientScope()
    {
        ArrangeValidTokenOfClient(
            "valid_token_123",
            clientProfile: null,
            new AuthorizationContext(TestConstants.DefaultClientId, [Scopes.Profile], requestedClaims: null));
        var clientRequest = CreateClientRequest(
            authHeader: new AuthenticationHeaderValue(TokenTypes.Bearer, "valid_token_123"));

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, CreateUserInfoRequest(), clientRequest);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InsufficientScope, error.Error);
    }

    // The DPoP proof is a JWT the server processes too, so it is judged under the profile of the token's client
    [Fact]
    public async Task ValidateAsync_HandsTheTokensClientToTheProofCheck()
    {
        var clientInfo = ArrangeValidTokenOfClient("valid_token_123", ClientSecurityProfile.Fapi2);
        var refusal = new InvalidDPoPProofError("judged under the client's profile");
        _dpopValidator
            .Setup(v => v.ValidateAsync(
                TestTenant.Matched, clientInfo, It.IsAny<ClientRequest>(), It.IsAny<JsonWebToken>(), "valid_token_123"))
            .ReturnsAsync(refusal);
        var clientRequest = CreateClientRequest(
            authHeader: new AuthenticationHeaderValue(TokenTypes.DPoP, "valid_token_123"));

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, CreateUserInfoRequest(), clientRequest);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(refusal, error with { DPoPAlgorithmsAdmitted = null, SecurityProfile = null });
    }
}
