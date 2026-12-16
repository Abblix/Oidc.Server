// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Authorization.Validation;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Issuer;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Microsoft.Extensions.Options;
using Abblix.Oidc.Server.Features.ReusePrevention;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Authorization.Validation;

public class PkceValidatorTests
{
    private const string ClientId = TestConstants.DefaultClientId;
    private const string CodeChallengeS256 = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    private const string CodeChallengePlain = "test_code_verifier_plain_of_43_characters__";

    private readonly PkceValidator _validator;

    public PkceValidatorTests()
    {
        _validator = CreateValidator();
    }

    private static PkceValidator CreateValidator(IAuthorizationValueReuseDetector? reuseDetector = null)
        => new(
            reuseDetector ?? Mock.Of<IAuthorizationValueReuseDetector>());

    // RFC 9700 section 2.1.1: a code_challenge must be transaction-specific,
    // so a structurally valid S256 challenge is still refused when reused.
    [Fact]
    public async Task ValidateAsync_WithReusedCodeChallenge_ShouldFail()
    {
        var reuseDetector = new Mock<IAuthorizationValueReuseDetector>();
        reuseDetector
            .Setup(d => d.IsReusedAsync(TestTenant.Matched, ClientId, It.IsAny<string>(), CodeChallengeS256))
            .ReturnsAsync(true);
        var validator = CreateValidator(reuseDetector: reuseDetector.Object);
        var context = CreateContext(
            codeChallenge: CodeChallengeS256,
            codeChallengeMethod: CodeChallengeMethods.S256);

        var result = await validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
    }

    private static AuthorizationValidationContext CreateContext(
        string? codeChallenge = null,
        string? codeChallengeMethod = null,
        bool? pkceRequired = null,
        bool plainPkceAllowed = false,
        ClientSecurityProfile? securityProfile = null,
        string[]? responseType = null)
    {
        var request = new AuthorizationRequest
        {
            ClientId = ClientId,
            ResponseType = responseType ?? [ResponseTypes.Code],
            RedirectUri = new Uri("https://client.example.com/callback"),
            Scope = [Scopes.OpenId],
            CodeChallenge = codeChallenge,
            CodeChallengeMethod = codeChallengeMethod,
        };

        var clientInfo = new ClientInfo(ClientId)
        {
            PkceRequired = pkceRequired,
            PlainPkceAllowed = plainPkceAllowed,
            SecurityProfile = securityProfile,
        };

        return new AuthorizationValidationContext(request)
        {
            Clients = Mock.Of<IClientInfoProvider>(),
            ClientInfo = clientInfo,
            ResponseMode = ResponseModes.Query,
            ValidRedirectUri = request.RedirectUri,
        };
    }

    [Fact]
    public async Task ValidateAsync_WithS256CodeChallenge_ShouldSucceed()
    {
        var context = CreateContext(
            codeChallenge: CodeChallengeS256,
            codeChallengeMethod: CodeChallengeMethods.S256);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithPlainCodeChallengeWhenAllowed_ShouldSucceed()
    {
        var context = CreateContext(
            codeChallenge: CodeChallengePlain,
            codeChallengeMethod: CodeChallengeMethods.Plain,
            plainPkceAllowed: true);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithPlainCodeChallengeWhenNotAllowed_ShouldReturnError()
    {
        var context = CreateContext(
            codeChallenge: CodeChallengePlain,
            codeChallengeMethod: CodeChallengeMethods.Plain,
            plainPkceAllowed: false);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRequest, result.Error);
        Assert.Contains(CodeChallengeMethods.Plain, result.ErrorDescription, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(context.ValidRedirectUri, result.RedirectUri);
        Assert.Equal(context.ResponseMode, result.ResponseMode);
    }

    [Fact]
    public async Task ValidateAsync_WithoutPkceWhenRequired_ShouldReturnError()
    {
        var context = CreateContext(pkceRequired: true);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRequest, result.Error);
        Assert.Contains("requires PKCE", result.ErrorDescription, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(context.ValidRedirectUri, result.RedirectUri);
        Assert.Equal(context.ResponseMode, result.ResponseMode);
    }

    [Fact]
    public async Task ValidateAsync_WithoutPkceWhenRequirementIsNull_ShouldReturnError()
    {
        var context = CreateContext(pkceRequired: null);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRequest, result.Error);
        Assert.Contains("requires PKCE", result.ErrorDescription, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task ValidateAsync_WithoutPkceWhenNotRequired_ShouldSucceed()
    {
        var context = CreateContext(pkceRequired: false);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    // RFC 7636 section 4.3: the method "defaults to "plain" if not present in the request", and the request
    // goes on carrying it, so the token endpoint verifies the code the same way.
    [Fact]
    public async Task ValidateAsync_WithCodeChallengeWithoutMethod_ShouldUseDefaultPlain()
    {
        var context = CreateContext(
            codeChallenge: CodeChallengePlain,
            codeChallengeMethod: null,
            plainPkceAllowed: true);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Equal(CodeChallengeMethods.Plain, context.Request.CodeChallengeMethod);
    }

    [Fact]
    public async Task ValidateAsync_WithCodeChallengeWithoutMethodWhenPlainNotAllowed_ShouldReturnError()
    {
        var context = CreateContext(
            codeChallenge: CodeChallengePlain,
            codeChallengeMethod: null,
            plainPkceAllowed: false);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRequest, result.Error);
    }

    // A request issuing no code has nothing for a code_challenge to protect, so no method means nothing here.
    [Fact]
    public async Task ValidateAsync_WithCodeChallengeWithoutMethodAndNoCode_IsNotReadAsPlain()
    {
        var context = CreateContext(
            codeChallenge: CodeChallengePlain,
            codeChallengeMethod: null,
            plainPkceAllowed: false,
            responseType: [ResponseTypes.IdToken]);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Null(context.Request.CodeChallengeMethod);
    }

    // RFC 7636 section 4.4.1: an unsupported transformation is answered with invalid_request.
    [Fact]
    public async Task ValidateAsync_WithUnsupportedCodeChallengeMethod_IsRefused()
    {
        var context = CreateContext(
            codeChallenge: CodeChallengeS256,
            codeChallengeMethod: "custom-method");

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRequest, result.Error);
    }

    [Fact]
    public async Task ValidateAsync_WithS256WhenPkceNotRequired_ShouldSucceed()
    {
        var context = CreateContext(
            codeChallenge: CodeChallengeS256,
            codeChallengeMethod: CodeChallengeMethods.S256,
            pkceRequired: false);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithPlainWhenRequiredAndAllowed_ShouldSucceed()
    {
        var context = CreateContext(
            codeChallenge: CodeChallengePlain,
            codeChallengeMethod: CodeChallengeMethods.Plain,
            pkceRequired: true,
            plainPkceAllowed: true);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithPlainWhenRequiredButNotAllowed_ShouldReturnError()
    {
        var context = CreateContext(
            codeChallenge: CodeChallengePlain,
            codeChallengeMethod: CodeChallengeMethods.Plain,
            pkceRequired: true,
            plainPkceAllowed: false);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRequest, result.Error);
        Assert.Contains(CodeChallengeMethods.Plain, result.ErrorDescription, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task ValidateAsync_WithEmptyCodeChallengeWhenNotRequired_ShouldSucceed()
    {
        var context = CreateContext(
            codeChallenge: string.Empty,
            pkceRequired: false);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithEmptyCodeChallengeWhenRequired_ShouldReturnError()
    {
        var context = CreateContext(
            codeChallenge: string.Empty,
            pkceRequired: true);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRequest, result.Error);
    }

    // OAuth 2.1 (draft-ietf-oauth-v2-1-17) section 4.1.1 and RFC 7636 section 4.2:
    // "code-challenge = 43*128unreserved", for either method.
    [Theory]
    [InlineData(43, CodeChallengeMethods.S256)]
    [InlineData(128, CodeChallengeMethods.S256)]
    [InlineData(43, CodeChallengeMethods.Plain)]
    [InlineData(128, CodeChallengeMethods.Plain)]
    public async Task ValidateAsync_WithAWellFormedCodeChallenge_ShouldSucceed(int length, string method)
    {
        var context = CreateContext(
            codeChallenge: "a-b_c.d~e" + new string('x', length - 9),
            codeChallengeMethod: method,
            plainPkceAllowed: true);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Theory]
    [InlineData("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-c")]
    [InlineData("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM=")]
    [InlineData("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw+cM")]
    [InlineData("a-b_c.d~e")]
    [InlineData("   ")]
    public async Task ValidateAsync_WithAMalformedCodeChallenge_IsRefused(string codeChallenge)
    {
        var context = CreateContext(codeChallenge: codeChallenge, codeChallengeMethod: CodeChallengeMethods.S256);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Equal(ErrorCodes.InvalidRequest, result?.Error);
        Assert.Equal(context.ValidRedirectUri, result?.RedirectUri);
    }

    // A request issuing no code has nothing for the challenge to protect, so a malformed one passes.
    [Fact]
    public async Task ValidateAsync_WithAMalformedCodeChallengeAndNoCodeIssued_Succeeds()
    {
        var context = CreateContext(
            codeChallenge: "a-b_c.d~e",
            codeChallengeMethod: CodeChallengeMethods.S256,
            responseType: [ResponseTypes.IdToken]);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithACodeChallengeLongerThan128Characters_IsRefused()
    {
        var context = CreateContext(codeChallenge: new string('a', 129), codeChallengeMethod: CodeChallengeMethods.S256);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Equal(ErrorCodes.InvalidRequest, result?.Error);
    }

    [Fact]
    public async Task ValidateAsync_ErrorResponse_ShouldIncludeRedirectUri()
    {
        var redirectUri = new Uri("https://client.example.com/callback");
        var context = CreateContext(pkceRequired: true);
        context.ValidRedirectUri = redirectUri;

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(redirectUri, result.RedirectUri);
    }

    [Fact]
    public async Task ValidateAsync_ErrorResponse_ShouldIncludeResponseMode()
    {
        const string responseMode = ResponseModes.Fragment;
        var context = CreateContext(pkceRequired: true);
        context.ResponseMode = responseMode;

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(responseMode, result.ResponseMode);
    }

    // The method is refused even without a code_challenge: the token endpoint could not compute it.
    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public async Task ValidateAsync_WithUnsupportedMethodAndNoChallenge_IsRefused(string? codeChallenge)
    {
        var context = CreateContext(
            codeChallenge: codeChallenge,
            codeChallengeMethod: "custom-method",
            pkceRequired: false);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRequest, result.Error);
    }

    // A request issuing no code has nothing for PKCE to protect, so its method is not judged.
    [Fact]
    public async Task ValidateAsync_WithUnsupportedMethodAndNoCodeIssued_Succeeds()
    {
        var context = CreateContext(
            codeChallengeMethod: "custom-method",
            responseType: [ResponseTypes.IdToken]);

        Assert.Null(await _validator.ValidateAsync(SingleIssuer.Tenant, context));
    }

    // RFC 7636 code_challenge_method values are case-sensitive, so PLAIN is unsupported rather than plain.
    [Fact]
    public async Task ValidateAsync_WithUppercasePlainMethod_IsRefusedAsUnsupported()
    {
        var context = CreateContext(
            codeChallenge: CodeChallengePlain,
            codeChallengeMethod: "PLAIN",
            plainPkceAllowed: true);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRequest, result.Error);
    }

    // FAPI 2.0 names S256 as the sole code_challenge_method.
    [Fact]
    public async Task ValidateAsync_Fapi2WithS256_ShouldSucceed()
    {
        var context = CreateContext(
            codeChallenge: CodeChallengeS256,
            codeChallengeMethod: CodeChallengeMethods.S256,
            securityProfile: ClientSecurityProfile.Fapi2);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    // FAPI 2.0 tightens to S256, which the client's PlainPkceAllowed toggle cannot loosen.
    [Fact]
    public async Task ValidateAsync_Fapi2WithPlainEvenWhenAllowed_ShouldReturnError()
    {
        var context = CreateContext(
            codeChallenge: CodeChallengePlain,
            codeChallengeMethod: CodeChallengeMethods.Plain,
            plainPkceAllowed: true,
            securityProfile: ClientSecurityProfile.Fapi2);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRequest, result.Error);
        Assert.Contains(CodeChallengeMethods.S256, result.ErrorDescription, StringComparison.OrdinalIgnoreCase);
    }

    // FAPI 2.0 restricts the method to exactly S256, so the non-standard S512 extension is refused too.
    [Fact]
    public async Task ValidateAsync_Fapi2WithS512_ShouldReturnError()
    {
        var context = CreateContext(
            codeChallenge: CodeChallengeS256,
            codeChallengeMethod: CodeChallengeMethods.S512,
            securityProfile: ClientSecurityProfile.Fapi2);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRequest, result.Error);
        Assert.Contains(CodeChallengeMethods.S256, result.ErrorDescription, StringComparison.OrdinalIgnoreCase);
    }

    // A missing method defaults to plain (RFC 7636 section 4.3), which FAPI 2.0 does not allow.
    [Fact]
    public async Task ValidateAsync_Fapi2WithChallengeAndNoMethod_ShouldReturnError()
    {
        var context = CreateContext(
            codeChallenge: CodeChallengeS256,
            codeChallengeMethod: null,
            securityProfile: ClientSecurityProfile.Fapi2);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRequest, result.Error);
        Assert.Contains(CodeChallengeMethods.S256, result.ErrorDescription, StringComparison.OrdinalIgnoreCase);
    }

    // FAPI 2.0 makes PKCE mandatory, and the client's PkceRequired=false cannot weaken it.
    [Fact]
    public async Task ValidateAsync_Fapi2WithoutPkceEvenWhenNotRequired_ShouldReturnError()
    {
        var context = CreateContext(
            pkceRequired: false,
            securityProfile: ClientSecurityProfile.Fapi2);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRequest, result.Error);
        Assert.Contains("requires PKCE", result.ErrorDescription, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task ValidateAsync_GlobalDefaultFapi2_RestrictsUnprofiledClientToS256()
    {
        var validator = CreateValidator();
        var context = CreateContext(
            codeChallenge: CodeChallengePlain,
            codeChallengeMethod: CodeChallengeMethods.Plain,
            plainPkceAllowed: true,
            securityProfile: null);

        var result = await validator.ValidateAsync(new TestIssuer { DefaultSecurityProfile = ClientSecurityProfile.Fapi2 }.ToTenant(), context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRequest, result.Error);
        Assert.Contains(CodeChallengeMethods.S256, result.ErrorDescription, StringComparison.OrdinalIgnoreCase);
    }

    // A deployment-wide profile is a floor: otherwise one client registered with None, which does not read
    // as weakening the server, would be served under none of its controls.
    [Fact]
    public async Task ValidateAsync_ExplicitNoneUnderGlobalDefaultFapi2_StillRefusesPlain()
    {
        var validator = CreateValidator();
        var context = CreateContext(
            codeChallenge: CodeChallengePlain,
            codeChallengeMethod: CodeChallengeMethods.Plain,
            plainPkceAllowed: true,
            securityProfile: ClientSecurityProfile.None);

        var result = await validator.ValidateAsync(new TestIssuer { DefaultSecurityProfile = ClientSecurityProfile.Fapi2 }.ToTenant(), context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRequest, result.Error);
        Assert.Contains(CodeChallengeMethods.S256, result.ErrorDescription, StringComparison.OrdinalIgnoreCase);
    }

    // RFC 7636 protects the code exchange, so a request issuing no code needs no challenge.
    [Fact]
    public async Task ValidateAsync_PureImplicitToken_WithoutCodeChallenge_ShouldSucceed()
    {
        var context = CreateContext(
            responseType: [ResponseTypes.Token],
            pkceRequired: null);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_PureImplicitIdToken_WhenPkceRequired_ShouldSucceed()
    {
        var context = CreateContext(
            responseType: [ResponseTypes.IdToken],
            pkceRequired: true);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    // code id_token still returns a code, so a token in the response does not lift PKCE.
    [Fact]
    public async Task ValidateAsync_HybridWithoutCodeChallenge_WhenRequired_ShouldReturnError()
    {
        var context = CreateContext(
            responseType: [ResponseTypes.Code, ResponseTypes.IdToken],
            pkceRequired: true);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRequest, result.Error);
        Assert.Contains("requires PKCE", result.ErrorDescription, StringComparison.OrdinalIgnoreCase);
    }

    // RFC 8252 section 8.1 has a server reject a native app without PKCE, and RFC 9700 section 2.1.1 has public
    // clients use it, so only a confidential web client keeps the opt-out, however it came to be registered.
    [Theory]
    [InlineData(ApplicationTypes.Native, ClientAuthenticationMethods.None, false)]
    [InlineData(ApplicationTypes.Native, ClientAuthenticationMethods.ClientSecretBasic, false)]
    [InlineData(ApplicationTypes.Web, ClientAuthenticationMethods.None, false)]
    [InlineData(ApplicationTypes.Web, ClientAuthenticationMethods.ClientSecretBasic, true)]
    [InlineData(ApplicationTypes.Web, ClientAuthenticationMethods.PrivateKeyJwt, true)]
    public async Task ValidateAsync_WithoutPkceForAClientThatTurnedItOff_IsServedOnlyForAConfidentialWebClient(
        string applicationType, string authMethod, bool served)
    {
        var context = CreateContext(pkceRequired: false);
        context.ClientInfo.ApplicationType = applicationType;
        context.ClientInfo.TokenEndpointAuthMethod = authMethod;

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        if (served)
        {
            Assert.Null(result);
        }
        else
        {
            Assert.NotNull(result);
            Assert.Equal(ErrorCodes.InvalidRequest, result.Error);
        }
    }
}
