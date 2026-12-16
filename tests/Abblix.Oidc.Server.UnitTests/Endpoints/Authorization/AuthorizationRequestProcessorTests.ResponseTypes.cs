// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Linq;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Authorization;
using Abblix.Oidc.Server.Endpoints.Authorization.Interfaces;
using Abblix.Oidc.Server.Endpoints.Authorization.Validation;
using Abblix.Oidc.Server.Endpoints.Configuration.Interfaces;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.ResponseObject;
using Abblix.Oidc.Server.Features.ReusePrevention;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.ImplicitFlow;
using Abblix.Oidc.Server.Features.Tokens;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Microsoft.Extensions.Logging.Abstractions;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Authorization;

public partial class AuthorizationRequestProcessorTests
{
    [Fact]
    public async Task ProcessAsync_WithResponseTypeCode_ShouldGenerateAuthorizationCode()
    {
        var request = CreateRequest(responseType: [ResponseTypes.Code]);
        var session = CreateAuthSession();
        var consents = CreateConsents();
        var expectedCode = "auth_code_123";

        _authSessionService
            .Setup(s => s.GetAvailableAuthSessions())
            .Returns(new[] { session }.ToAsyncEnumerable());

        _consentsProvider
            .Setup(p => p.GetUserConsentsAsync(TestTenant.Matched, request, session))
            .ReturnsAsync(consents);

        _authorizationCodeService
            .Setup(s => s.GenerateAuthorizationCodeAsync(
                TestTenant.Matched,
                It.IsAny<AuthorizedGrant>(),
                request.ClientInfo.AuthorizationCodeExpiresIn))
            .ReturnsAsync(expectedCode);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        var success = Assert.IsType<SuccessfullyAuthenticated>(result);
        Assert.Equal(expectedCode, success.Code);
        Assert.Null(success.AccessToken);
        Assert.Null(success.IdToken);
    }

    // RFC 8707 section 2: a resource with no key a token can be encrypted to is invalid_target here as
    // at the token endpoint, not a server error.
    [Fact]
    public async Task ProcessAsync_WithResponseTypeToken_ForAResourceWithoutAUsableKey_IsInvalidTarget()
    {
        var request = CreateRequest(responseType: [ResponseTypes.Token]);
        var session = CreateAuthSession();

        _authSessionService
            .Setup(s => s.GetAvailableAuthSessions())
            .Returns(new[] { session }.ToAsyncEnumerable());
        _consentsProvider
            .Setup(p => p.GetUserConsentsAsync(TestTenant.Matched, request, session))
            .ReturnsAsync(CreateConsents());
        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(TestTenant.Matched, session, It.IsAny<AuthorizationContext>(), request.ClientInfo, null, It.IsAny<DateTimeOffset?>()))
            .ThrowsAsync(new AudienceKeyRefusedException([new Uri("https://orders.example.com")], "RSA-OAEP-256", "refused"));

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        var error = Assert.IsType<AuthorizationError>(result);
        Assert.Equal(ErrorCodes.InvalidTarget, error.Error);
        Assert.Equal(request.Model.RedirectUri, error.RedirectUri);
    }

    [Fact]
    public async Task ProcessAsync_WithResponseTypeToken_ShouldGenerateAccessToken()
    {
        var request = CreateRequest(responseType: [ResponseTypes.Token]);
        var session = CreateAuthSession();
        var consents = CreateConsents();
        var jwt = new JsonWebToken();
        var expectedToken = new EncodedJsonWebToken(jwt, "access_token_jwt");

        _authSessionService
            .Setup(s => s.GetAvailableAuthSessions())
            .Returns(new[] { session }.ToAsyncEnumerable());

        _consentsProvider
            .Setup(p => p.GetUserConsentsAsync(TestTenant.Matched, request, session))
            .ReturnsAsync(consents);

        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(TestTenant.Matched, session, It.IsAny<AuthorizationContext>(), request.ClientInfo, null, It.IsAny<DateTimeOffset?>()))
            .ReturnsAsync(expectedToken);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        var success = Assert.IsType<SuccessfullyAuthenticated>(result);
        Assert.Null(success.Code);
        Assert.Same(expectedToken, success.AccessToken);
        Assert.Equal(TokenTypes.Bearer, success.TokenType);
        Assert.Null(success.IdToken);
    }

    // RFC 6749 sections 3.3 and 4.2.2: when consent narrows the grant, the scope of an implicit
    // response names the granted scope, not the requested one.
    [Fact]
    public async Task ProcessAndEncode_ImplicitFlowWithNarrowedConsent_EmitsGrantedScopeNotRequested()
    {
        var request = CreateRequest(
            responseType: [ResponseTypes.Token],
            scope: [Scopes.OpenId, Scopes.Profile, Scopes.Email]);
        var session = CreateAuthSession();
        var consents = CreateConsents(
            grantedScopes: [new ScopeDefinition(Scopes.OpenId), new ScopeDefinition(Scopes.Profile)]);

        var accessToken = new EncodedJsonWebToken(new JsonWebToken(), "access_token_jwt");

        _authSessionService
            .Setup(s => s.GetAvailableAuthSessions())
            .Returns(new[] { session }.ToAsyncEnumerable());
        _consentsProvider
            .Setup(p => p.GetUserConsentsAsync(TestTenant.Matched, request, session))
            .ReturnsAsync(consents);

        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(TestTenant.Matched, session, It.IsAny<AuthorizationContext>(), request.ClientInfo, null, It.IsAny<DateTimeOffset?>()))
            .ReturnsAsync(accessToken);

        var response = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        // Encode through the real response encoder. Query (non-JARM) mode means no response JWT is built,
        // so the JWT builder is never invoked; iss advertising is disabled, so the issuer is not read.
        var metadata = new Mock<IAuthorizationMetadataProvider>(MockBehavior.Strict);
        metadata.SetupGet(m => m.AuthorizationResponseIssParameterSupported).Returns(false);
        var encoder = new AuthorizationResponseEncoder(
            metadata.Object,
            new Mock<IResponseJwtBuilder>(MockBehavior.Strict).Object);

        await encoder.EncodeAsync(
            SingleIssuer.Tenant, response, new Mock<IClientInfoProvider>(MockBehavior.Strict).Object);

        var success = Assert.IsType<SuccessfullyAuthenticated>(response);
        Assert.Equal($"{Scopes.OpenId} {Scopes.Profile}", success.Scope);
    }

    [Fact]
    public async Task ProcessAsync_WithResponseTypeIdToken_ShouldGenerateIdToken()
    {
        var request = CreateRequest(responseType: [ResponseTypes.IdToken]);
        var session = CreateAuthSession();
        var consents = CreateConsents();
        var jwt = new JsonWebToken();
        var expectedIdToken = new EncodedJsonWebToken(jwt, "id_token_jwt");

        _authSessionService
            .Setup(s => s.GetAvailableAuthSessions())
            .Returns(new[] { session }.ToAsyncEnumerable());

        _consentsProvider
            .Setup(p => p.GetUserConsentsAsync(TestTenant.Matched, request, session))
            .ReturnsAsync(consents);

        _identityTokenService
            .Setup(s => s.CreateIdentityTokenAsync(TestTenant.Matched, IdentityTokenRequestArg.For(request.ClientInfo, true, null, null, null, session, null)))
            .ReturnsAsync(expectedIdToken);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        var success = Assert.IsType<SuccessfullyAuthenticated>(result);
        Assert.Null(success.Code);
        Assert.Null(success.AccessToken);
        Assert.Same(expectedIdToken, success.IdToken);
    }

    // An ID token the client's keys cannot receive is answered on the error response.
    [Fact]
    public async Task ProcessAsync_WithResponseTypeIdToken_TheClientsKeySetCannotReceive_IsAnsweredWithTheRefusal()
    {
        var request = CreateRequest(responseType: [ResponseTypes.IdToken]);
        var session = CreateAuthSession();

        _authSessionService
            .Setup(s => s.GetAvailableAuthSessions())
            .Returns(new[] { session }.ToAsyncEnumerable());
        _consentsProvider
            .Setup(p => p.GetUserConsentsAsync(TestTenant.Matched, request, session))
            .ReturnsAsync(CreateConsents());
        _identityTokenService
            .Setup(s => s.CreateIdentityTokenAsync(TestTenant.Matched, IdentityTokenRequestArg.For(request.ClientInfo, true, null, null, null, session, null)))
            .ReturnsAsync(new OidcError(ErrorCodes.InvalidClient, "no usable key"));

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        var error = Assert.IsType<AuthorizationError>(result);
        Assert.Equal(ErrorCodes.UnauthorizedClient, error.Error);
        Assert.Equal(request.Model.RedirectUri, error.RedirectUri);
    }

    [Fact]
    public async Task ProcessAsync_WithResponseTypeCodeToken_ShouldGenerateBoth()
    {
        var request = CreateRequest(responseType: [ResponseTypes.Code, ResponseTypes.Token]);
        var session = CreateAuthSession();
        var consents = CreateConsents();
        var expectedCode = "auth_code_123";
        var jwt = new JsonWebToken();
        var expectedToken = new EncodedJsonWebToken(jwt, "access_token_jwt");

        _authSessionService
            .Setup(s => s.GetAvailableAuthSessions())
            .Returns(new[] { session }.ToAsyncEnumerable());

        _consentsProvider
            .Setup(p => p.GetUserConsentsAsync(TestTenant.Matched, request, session))
            .ReturnsAsync(consents);

        _authorizationCodeService
            .Setup(s => s.GenerateAuthorizationCodeAsync(
                TestTenant.Matched,
                It.IsAny<AuthorizedGrant>(),
                request.ClientInfo.AuthorizationCodeExpiresIn))
            .ReturnsAsync(expectedCode);

        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(TestTenant.Matched, session, It.IsAny<AuthorizationContext>(), request.ClientInfo, null, It.IsAny<DateTimeOffset?>()))
            .ReturnsAsync(expectedToken);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        var success = Assert.IsType<SuccessfullyAuthenticated>(result);
        Assert.Equal(expectedCode, success.Code);
        Assert.Same(expectedToken, success.AccessToken);
        Assert.Equal(TokenTypes.Bearer, success.TokenType);
    }

    [Fact]
    public async Task ProcessAsync_ShouldBuildCorrectAuthorizationContext()
    {
        var nonce = "nonce_123";
        var codeChallenge = "challenge_123";
        var codeChallengeMethod = CodeChallengeMethods.S256;

        var authRequest = new AuthorizationRequest
        {
            ClientId = TestConstants.DefaultClientId,
            ResponseType = [ResponseTypes.Code],
            RedirectUri = TestConstants.DefaultRedirectUri,
            Scope = [Scopes.OpenId, Scopes.Email],
            Nonce = nonce,
            CodeChallenge = codeChallenge,
            CodeChallengeMethod = codeChallengeMethod,
        };

        var clientInfo = new ClientInfo(TestConstants.DefaultClientId)
        {
            AuthorizationCodeExpiresIn = TimeSpan.FromMinutes(10),
        };

        var grantedScopes = new[] { new ScopeDefinition(Scopes.OpenId), new ScopeDefinition(Scopes.Email) };
        var grantedResources = new[] { new ResourceDefinition(new Uri("https://api.example.com")) };

        var context = new AuthorizationValidationContext(authRequest)
        {
            Clients = Mock.Of<IClientInfoProvider>(),
            ClientInfo = clientInfo,
            ResponseMode = ResponseModes.Query,
            Scope = grantedScopes,
            Resources = grantedResources,
        };

        var request = new ValidAuthorizationRequest(context);
        var session = CreateAuthSession();

        var consents = CreateConsents(grantedScopes: grantedScopes, grantedResources: grantedResources);

        AuthorizedGrant? capturedGrant = null;

        _authSessionService
            .Setup(s => s.GetAvailableAuthSessions())
            .Returns(new[] { session }.ToAsyncEnumerable());

        _consentsProvider
            .Setup(p => p.GetUserConsentsAsync(TestTenant.Matched, request, session))
            .ReturnsAsync(consents);

        _authorizationCodeService
            .Setup(s => s.GenerateAuthorizationCodeAsync(
                TestTenant.Matched,
                It.IsAny<AuthorizedGrant>(),
                request.ClientInfo.AuthorizationCodeExpiresIn))
            .Callback<TenantDefinition, AuthorizedGrant, TimeSpan>((_, grant, _) => capturedGrant = grant)
            .ReturnsAsync("code");

        await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.NotNull(capturedGrant);
        var authContext = capturedGrant.Context;
        Assert.Equal(TestConstants.DefaultClientId, authContext.ClientId);
        Assert.Equal(grantedScopes.Select(s => s.Scope).ToArray(), authContext.Scope);
        Assert.Equal(grantedResources.Select(r => r.Resource).ToArray(), authContext.Resources);
        Assert.Equal(nonce, authContext.Nonce);
        Assert.Equal(codeChallenge, authContext.CodeChallenge);
        Assert.Equal(codeChallengeMethod, authContext.CodeChallengeMethod);
        Assert.Equal(request.Model.RedirectUri, authContext.RedirectUri);
    }

    // FAPI 1.0 Part 2 section 5.2.2.1: an ID token used as a detached signature includes s_hash when
    // the client supplied a state, so the echoed state must reach the token service.
    [Fact]
    public async Task ProcessAsync_WithResponseTypeCodeIdTokenAndState_PassesTheStateToTheIdToken()
    {
        const string state = "VgSUIEnflnDxTe1vAtr54o";
        var request = CreateRequest(responseType: [ResponseTypes.Code, ResponseTypes.IdToken], state: state);
        var session = CreateAuthSession();
        var expectedIdToken = new EncodedJsonWebToken(new JsonWebToken(), "id_token_jwt");

        _authSessionService
            .Setup(s => s.GetAvailableAuthSessions())
            .Returns(new[] { session }.ToAsyncEnumerable());

        _consentsProvider
            .Setup(p => p.GetUserConsentsAsync(TestTenant.Matched, request, session))
            .ReturnsAsync(CreateConsents());

        _authorizationCodeService
            .Setup(s => s.GenerateAuthorizationCodeAsync(
                TestTenant.Matched,
                It.IsAny<AuthorizedGrant>(),
                request.ClientInfo.AuthorizationCodeExpiresIn))
            .ReturnsAsync("auth_code_123");

        _identityTokenService
            .Setup(s => s.CreateIdentityTokenAsync(TestTenant.Matched, IdentityTokenRequestArg.For(request.ClientInfo, false, "auth_code_123", null, state, session, null)))
            .ReturnsAsync(expectedIdToken);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        var success = Assert.IsType<SuccessfullyAuthenticated>(result);
        Assert.Same(expectedIdToken, success.IdToken);
    }

    [Fact]
    public async Task ProcessAsync_WithResponseTypeCodeIdToken_ShouldGenerateBoth()
    {
        var request = CreateRequest(responseType: [ResponseTypes.Code, ResponseTypes.IdToken]);
        var session = CreateAuthSession();
        var consents = CreateConsents();
        var expectedCode = "auth_code_123";
        var jwt = new JsonWebToken();
        var expectedIdToken = new EncodedJsonWebToken(jwt, "id_token_jwt");

        _authSessionService
            .Setup(s => s.GetAvailableAuthSessions())
            .Returns(new[] { session }.ToAsyncEnumerable());

        _consentsProvider
            .Setup(p => p.GetUserConsentsAsync(TestTenant.Matched, request, session))
            .ReturnsAsync(consents);

        _authorizationCodeService
            .Setup(s => s.GenerateAuthorizationCodeAsync(
                TestTenant.Matched,
                It.IsAny<AuthorizedGrant>(),
                request.ClientInfo.AuthorizationCodeExpiresIn))
            .ReturnsAsync(expectedCode);

        _identityTokenService
            .Setup(s => s.CreateIdentityTokenAsync(TestTenant.Matched, IdentityTokenRequestArg.For(request.ClientInfo, false, expectedCode, null, null, session, null)))
            .ReturnsAsync(expectedIdToken);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        var success = Assert.IsType<SuccessfullyAuthenticated>(result);
        Assert.Equal(expectedCode, success.Code);
        Assert.Null(success.AccessToken);
        Assert.Same(expectedIdToken, success.IdToken);
    }

    [Fact]
    public async Task ProcessAsync_WithResponseTypeTokenIdToken_ShouldGenerateBoth()
    {
        var request = CreateRequest(responseType: [ResponseTypes.Token, ResponseTypes.IdToken]);
        var session = CreateAuthSession();
        var consents = CreateConsents();
        var accessJwt = new JsonWebToken();
        var expectedToken = new EncodedJsonWebToken(accessJwt, "access_token_jwt");
        var idJwt = new JsonWebToken();
        var expectedIdToken = new EncodedJsonWebToken(idJwt, "id_token_jwt");

        _authSessionService
            .Setup(s => s.GetAvailableAuthSessions())
            .Returns(new[] { session }.ToAsyncEnumerable());

        _consentsProvider
            .Setup(p => p.GetUserConsentsAsync(TestTenant.Matched, request, session))
            .ReturnsAsync(consents);

        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(TestTenant.Matched, session, It.IsAny<AuthorizationContext>(), request.ClientInfo, null, It.IsAny<DateTimeOffset?>()))
            .ReturnsAsync(expectedToken);

        _identityTokenService
            .Setup(s => s.CreateIdentityTokenAsync(TestTenant.Matched, IdentityTokenRequestArg.For(request.ClientInfo, false, null, expectedToken.EncodedJwt, null, session, null)))
            .ReturnsAsync(expectedIdToken);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        var success = Assert.IsType<SuccessfullyAuthenticated>(result);
        Assert.Null(success.Code);
        Assert.Same(expectedToken, success.AccessToken);
        Assert.Equal(TokenTypes.Bearer, success.TokenType);
        Assert.Same(expectedIdToken, success.IdToken);
    }

    // OpenID Connect Core 1.0 sections 3.3.2.11 and 3.2.2.10: the ID token hashes the code and token
    // issued beside it, so it is built after them whatever order the builders are registered in.
    [Fact]
    public async Task ProcessAsync_HybridResponse_HashesTheCodeAndTokenWhateverTheBuildersOrder()
    {
        var processor = ProcessorWith(
            new ConsentConstraintEnforcer(NullLogger<ConsentConstraintEnforcer>.Instance, _authorizationDetailsPolicy.Object),
            [
                new IdTokenResponseBuilder(_identityTokenService.Object),
                new TokenResponseBuilder(_accessTokenService.Object),
                new AuthorizationCodeBuilder(_authorizationCodeService.Object, Mock.Of<IAuthorizationValueReuseDetector>(detector => detector.TryReserveAsync(It.IsAny<TenantDefinition>(), It.IsAny<string>(), It.IsAny<string>(), It.IsAny<string>()) == Task.FromResult(true))),
            ]);

        var request = CreateRequest(responseType: [ResponseTypes.Code, ResponseTypes.IdToken, ResponseTypes.Token]);
        var session = CreateAuthSession();
        const string expectedCode = "auth_code_for_c_hash";
        var expectedToken = new EncodedJsonWebToken(new JsonWebToken(), "access_token_for_at_hash");
        var expectedIdToken = new EncodedJsonWebToken(new JsonWebToken(), "id_token_jwt");

        _authSessionService
            .Setup(s => s.GetAvailableAuthSessions())
            .Returns(new[] { session }.ToAsyncEnumerable());

        _consentsProvider
            .Setup(p => p.GetUserConsentsAsync(TestTenant.Matched, request, session))
            .ReturnsAsync(CreateConsents());

        _authorizationCodeService
            .Setup(s => s.GenerateAuthorizationCodeAsync(
                TestTenant.Matched, It.IsAny<AuthorizedGrant>(), request.ClientInfo.AuthorizationCodeExpiresIn))
            .ReturnsAsync(expectedCode);

        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(TestTenant.Matched, session, It.IsAny<AuthorizationContext>(), request.ClientInfo, null, It.IsAny<DateTimeOffset?>()))
            .ReturnsAsync(expectedToken);

        _identityTokenService
            .Setup(s => s.CreateIdentityTokenAsync(TestTenant.Matched, IdentityTokenRequestArg.For(request.ClientInfo, false, expectedCode, expectedToken.EncodedJwt, null, session, null)))
            .ReturnsAsync(expectedIdToken);

        var result = await processor.ProcessAsync(SingleIssuer.Tenant, request);

        var success = Assert.IsType<SuccessfullyAuthenticated>(result);
        Assert.Same(expectedIdToken, success.IdToken);
    }

    [Fact]
    public async Task ProcessAsync_WithResponseTypeCodeTokenIdToken_ShouldGenerateAll()
    {
        var request = CreateRequest(
            responseType: [ResponseTypes.Code, ResponseTypes.Token, ResponseTypes.IdToken]);
        var session = CreateAuthSession();
        var consents = CreateConsents();
        var expectedCode = "auth_code_123";
        var accessJwt = new JsonWebToken();
        var expectedToken = new EncodedJsonWebToken(accessJwt, "access_token_jwt");
        var idJwt = new JsonWebToken();
        var expectedIdToken = new EncodedJsonWebToken(idJwt, "id_token_jwt");

        _authSessionService
            .Setup(s => s.GetAvailableAuthSessions())
            .Returns(new[] { session }.ToAsyncEnumerable());

        _consentsProvider
            .Setup(p => p.GetUserConsentsAsync(TestTenant.Matched, request, session))
            .ReturnsAsync(consents);

        _authorizationCodeService
            .Setup(s => s.GenerateAuthorizationCodeAsync(
                TestTenant.Matched,
                It.IsAny<AuthorizedGrant>(),
                request.ClientInfo.AuthorizationCodeExpiresIn))
            .ReturnsAsync(expectedCode);

        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(TestTenant.Matched, session, It.IsAny<AuthorizationContext>(), request.ClientInfo, null, It.IsAny<DateTimeOffset?>()))
            .ReturnsAsync(expectedToken);

        _identityTokenService
            .Setup(s => s.CreateIdentityTokenAsync(TestTenant.Matched, IdentityTokenRequestArg.For(request.ClientInfo, false, expectedCode, expectedToken.EncodedJwt, null, session, null)))
            .ReturnsAsync(expectedIdToken);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        var success = Assert.IsType<SuccessfullyAuthenticated>(result);
        Assert.Equal(expectedCode, success.Code);
        Assert.Same(expectedToken, success.AccessToken);
        Assert.Equal(TokenTypes.Bearer, success.TokenType);
        Assert.Same(expectedIdToken, success.IdToken);
    }

    [Fact]
    public async Task ProcessAsync_ShouldPassSessionToTokenServices()
    {
        var request = CreateRequest(responseType: [ResponseTypes.Code]);
        var session = CreateAuthSession();
        var consents = CreateConsents();

        _authSessionService
            .Setup(s => s.GetAvailableAuthSessions())
            .Returns(new[] { session }.ToAsyncEnumerable());

        _consentsProvider
            .Setup(p => p.GetUserConsentsAsync(TestTenant.Matched, request, session))
            .ReturnsAsync(consents);

        _authorizationCodeService
            .Setup(s => s.GenerateAuthorizationCodeAsync(
                TestTenant.Matched,
                It.Is<AuthorizedGrant>(g => g.AuthSession == session),
                request.ClientInfo.AuthorizationCodeExpiresIn))
            .ReturnsAsync("code");

        await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        _authorizationCodeService.Verify(
            s => s.GenerateAuthorizationCodeAsync(
                TestTenant.Matched,
                It.Is<AuthorizedGrant>(g => g.AuthSession == session),
                request.ClientInfo.AuthorizationCodeExpiresIn),
            Times.Once);
    }

    [Fact]
    public async Task ProcessAsync_ShouldIncludeSessionIdInResult()
    {
        var sessionId = "test_session_id_123";
        var request = CreateRequest();
        var session = CreateAuthSession(sessionId: sessionId);
        var consents = CreateConsents();

        _authSessionService
            .Setup(s => s.GetAvailableAuthSessions())
            .Returns(new[] { session }.ToAsyncEnumerable());

        _consentsProvider
            .Setup(p => p.GetUserConsentsAsync(TestTenant.Matched, request, session))
            .ReturnsAsync(consents);

        _authorizationCodeService
            .Setup(s => s.GenerateAuthorizationCodeAsync(
                TestTenant.Matched,
                It.IsAny<AuthorizedGrant>(),
                request.ClientInfo.AuthorizationCodeExpiresIn))
            .ReturnsAsync("code");

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        var success = Assert.IsType<SuccessfullyAuthenticated>(result);
        Assert.Equal(sessionId, success.SessionId);
    }

    [Fact]
    public async Task ProcessAsync_WithIdTokenOnly_ShouldNotIncludeHashClaims()
    {
        var request = CreateRequest(responseType: [ResponseTypes.IdToken]);
        var session = CreateAuthSession();
        var consents = CreateConsents();
        var jwt = new JsonWebToken();
        var expectedIdToken = new EncodedJsonWebToken(jwt, "id_token_jwt");

        _authSessionService
            .Setup(s => s.GetAvailableAuthSessions())
            .Returns(new[] { session }.ToAsyncEnumerable());

        _consentsProvider
            .Setup(p => p.GetUserConsentsAsync(TestTenant.Matched, request, session))
            .ReturnsAsync(consents);

        _identityTokenService
            .Setup(s => s.CreateIdentityTokenAsync(TestTenant.Matched, IdentityTokenRequestArg.For(request.ClientInfo, true, null, null, null, session, null)))
            .ReturnsAsync(expectedIdToken);

        await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        _identityTokenService.Verify(
            s => s.CreateIdentityTokenAsync(TestTenant.Matched, IdentityTokenRequestArg.For(request.ClientInfo, true, null, null, null, session, null)),
            Times.Once);
    }
}
