// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Authorization.Validation;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Abblix.Oidc.Server.Features.ReusePrevention;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Authorization.Validation;

public class NonceValidatorTests
{
    private const string ClientId = TestConstants.DefaultClientId;
    private const string ValidNonce = "n-0S6_WzA2Mj";

    private readonly NonceValidator _validator;

    public NonceValidatorTests()
    {
        _validator = new NonceValidator(Mock.Of<IAuthorizationValueReuseDetector>());
    }

    private static AuthorizationValidationContext CreateContext(
        string[] responseType,
        string? nonce = null)
    {
        var request = new AuthorizationRequest
        {
            ClientId = ClientId,
            ResponseType = responseType,
            RedirectUri = new Uri("https://client.example.com/callback"),
            Scope = [Scopes.OpenId],
            Nonce = nonce,
        };

        var clientInfo = new ClientInfo(ClientId);

        return new AuthorizationValidationContext(request)
        {
            Clients = Mock.Of<IClientInfoProvider>(),
            ClientInfo = clientInfo,
            ResponseMode = ResponseModes.Query,
        };
    }

    [Fact]
    public async Task ValidateAsync_IdTokenResponseTypeWithNonce_ShouldSucceed()
    {
        var context = CreateContext([ResponseTypes.IdToken], nonce: ValidNonce);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    // RFC 9700 section 2.1.1: a nonce must be transaction-specific. The code response type keeps it optional,
    // so the rejection comes from reuse, not a missing nonce.
    [Fact]
    public async Task ValidateAsync_WithReusedNonce_ShouldFail()
    {
        var reuseDetector = new Mock<IAuthorizationValueReuseDetector>();
        reuseDetector
            .Setup(d => d.IsReusedAsync(TestTenant.Matched, ClientId, It.IsAny<string>(), ValidNonce))
            .ReturnsAsync(true);
        var validator = new NonceValidator(reuseDetector.Object);
        var context = CreateContext([ResponseTypes.Code], nonce: ValidNonce);

        var result = await validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
    }

    // OpenID Connect Core 1.0 section 3.2.2.1: nonce is REQUIRED in the implicit flow.
    [Fact]
    public async Task ValidateAsync_IdTokenResponseTypeWithoutNonce_ShouldReturnError()
    {
        var context = CreateContext([ResponseTypes.IdToken], nonce: null);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRequest, result.Error);
    }

    // Only an id_token from the authorization endpoint needs a nonce. The certification module
    // oidcc-ensure-request-without-nonce-succeeds-for-code-flow sends code token without one.
    [Fact]
    public async Task ValidateAsync_CodeTokenResponseTypeWithoutNonce_ShouldSucceed()
    {
        var context = CreateContext([ResponseTypes.Code, ResponseTypes.Token], nonce: null);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_IdTokenResponseTypeWithEmptyNonce_ShouldReturnError()
    {
        var context = CreateContext([ResponseTypes.IdToken], nonce: string.Empty);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRequest, result.Error);
    }

    [Fact]
    public async Task ValidateAsync_CodeResponseTypeWithoutNonce_ShouldSucceed()
    {
        var context = CreateContext([ResponseTypes.Code], nonce: null);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_CodeResponseTypeWithNonce_ShouldSucceed()
    {
        var context = CreateContext([ResponseTypes.Code], nonce: ValidNonce);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_TokenResponseTypeWithoutNonce_ShouldSucceed()
    {
        var context = CreateContext([ResponseTypes.Token], nonce: null);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    // OpenID Connect Core 1.0 section 3.3.2.1 requires a nonce when the response carries an id_token.
    [Fact]
    public async Task ValidateAsync_CodeIdTokenWithoutNonce_ShouldReturnError()
    {
        var context = CreateContext([ResponseTypes.Code, ResponseTypes.IdToken], nonce: null);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRequest, result.Error);
    }

    [Fact]
    public async Task ValidateAsync_CodeIdTokenWithNonce_ShouldSucceed()
    {
        var context = CreateContext([ResponseTypes.Code, ResponseTypes.IdToken], nonce: ValidNonce);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_CodeTokenIdTokenWithoutNonce_ShouldReturnError()
    {
        var context = CreateContext([ResponseTypes.Code, ResponseTypes.Token, ResponseTypes.IdToken], nonce: null);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRequest, result.Error);
    }

    [Fact]
    public async Task ValidateAsync_CodeTokenIdTokenWithNonce_ShouldSucceed()
    {
        var context = CreateContext([ResponseTypes.Code, ResponseTypes.Token, ResponseTypes.IdToken], nonce: ValidNonce);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_IdTokenTokenWithoutNonce_ShouldReturnError()
    {
        var context = CreateContext([ResponseTypes.IdToken, ResponseTypes.Token], nonce: null);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRequest, result.Error);
    }

    [Fact]
    public async Task ValidateAsync_IdTokenTokenWithNonce_ShouldSucceed()
    {
        var context = CreateContext([ResponseTypes.IdToken, ResponseTypes.Token], nonce: ValidNonce);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    // Only a null or empty nonce counts as missing, so a whitespace one passes.
    [Fact]
    public async Task ValidateAsync_IdTokenWithWhitespaceNonce_ShouldSucceed()
    {
        var context = CreateContext([ResponseTypes.IdToken], nonce: "   ");

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_IdTokenWithLongNonce_ShouldSucceed()
    {
        var longNonce = new string('a', 1000);
        var context = CreateContext([ResponseTypes.IdToken], nonce: longNonce);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_IdTokenWithSpecialCharactersInNonce_ShouldSucceed()
    {
        var specialNonce = "!@#$%^&*()_+-=[]{}|;:',.<>?/~`";
        var context = CreateContext([ResponseTypes.IdToken], nonce: specialNonce);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_IdTokenWithUnicodeNonce_ShouldSucceed()
    {
        var unicodeNonce = "نونس-مثال-العربية-中文随机数";
        var context = CreateContext([ResponseTypes.IdToken], nonce: unicodeNonce);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    // response_type values are case-sensitive, so ID_TOKEN is not id_token.
    [Fact]
    public async Task ValidateAsync_UppercaseIdTokenWithoutNonce_ShouldSucceed()
    {
        var context = CreateContext(["ID_TOKEN"], nonce: null);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_ResponseTypeWithIdTokenSubstring_ShouldNotRequireNonce()
    {
        var context = CreateContext(["custom_id_token"], nonce: null);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_ErrorResponse_ShouldIncludeRedirectUri()
    {
        var redirectUri = new Uri("https://client.example.com/callback");
        var context = CreateContext([ResponseTypes.IdToken], nonce: null);
        context.ValidRedirectUri = redirectUri;

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(redirectUri, result.RedirectUri);
    }

    [Fact]
    public async Task ValidateAsync_ErrorResponse_ShouldIncludeResponseMode()
    {
        const string responseMode = ResponseModes.Fragment;
        var context = CreateContext([ResponseTypes.IdToken], nonce: null);
        context.ResponseMode = responseMode;

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(responseMode, result.ResponseMode);
    }

    [Fact]
    public async Task ValidateAsync_IdTokenWithSingleCharacterNonce_ShouldSucceed()
    {
        var context = CreateContext([ResponseTypes.IdToken], nonce: "a");

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_IdTokenInDifferentPosition_WithoutNonce_ShouldReturnError()
    {
        var context = CreateContext([ResponseTypes.Token, ResponseTypes.IdToken], nonce: null);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRequest, result.Error);
    }

    [Fact]
    public async Task ValidateAsync_EmptyResponseType_ShouldNotThrow()
    {
        var context = CreateContext([], nonce: null);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_IdTokenWithNumericNonce_ShouldSucceed()
    {
        var context = CreateContext([ResponseTypes.IdToken], nonce: "1234567890");

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_IdTokenWithBase64Nonce_ShouldSucceed()
    {
        var base64Nonce = "SGVsbG8gV29ybGQh";
        var context = CreateContext([ResponseTypes.IdToken], nonce: base64Nonce);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    // FAPI 1.0 Part 1 section 5.2.2.2, taken in by Part 2 section 5.2.2: "If the client requests the openid scope,
    // the authorization server shall require the nonce parameter", whatever the response type.
    [Theory]
    [InlineData(ClientSecurityProfile.Fapi1Advanced, Scopes.OpenId, null, ErrorCodes.InvalidRequest)]
    [InlineData(ClientSecurityProfile.Fapi1Advanced, Scopes.OpenId, ValidNonce, null)]
    [InlineData(ClientSecurityProfile.Fapi1Advanced, Scopes.Profile, null, null)]
    [InlineData(null, Scopes.OpenId, null, null)]
    public async Task ValidateAsync_Fapi1Advanced_RequiresANonceWithTheOpenIdScope(
        ClientSecurityProfile? profile, string scope, string? nonce, string? expectedError)
    {
        var context = CreateContext([ResponseTypes.Code], nonce);
        context.Request = context.Request with { Scope = [scope] };
        context.ClientInfo.SecurityProfile = profile;
        context.ClientInfo.AllowedScopes = [scope];

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Equal(expectedError, result?.Error);
    }

    // FAPI 1.0 Part 1 section 5.2.2.2 asks for a nonce only when "the client requests the openid scope",
    // not when a default supplies it, on the first pass or on the way back from a page.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ValidateAsync_Fapi1Advanced_ADefaultOpenIdScope_AsksNoNonce(bool comingBack)
    {
        var context = CreateContext([ResponseTypes.Code], nonce: null);
        context.Request = context.Request with
        {
            Scope = comingBack ? [Scopes.OpenId] : [],
            ClientNamedNoScope = comingBack,
        };
        context.ClientInfo.SecurityProfile = ClientSecurityProfile.Fapi1Advanced;
        context.ClientInfo.DefaultScope = [Scopes.OpenId];

        Assert.Null(await _validator.ValidateAsync(SingleIssuer.Tenant, context));
    }
}
