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
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Authorization.Interfaces;
using Abblix.Oidc.Server.Endpoints.Authorization.Validation;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Issuer;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Authorization.Validation;

public class FlowTypeValidatorTests
{
    private const string ClientId = TestConstants.DefaultClientId;

    private readonly FlowTypeValidator _validator;

    public FlowTypeValidatorTests()
    {
        var logger = new Mock<ILogger<FlowTypeValidator>>(MockBehavior.Loose);
        // All three builders are registered, so the server-level support gate rejects no implicit or hybrid type.
        IAuthorizationResponseBuilder[] processors =
        [
            Mock.Of<IAuthorizationResponseBuilder>(b => b.ResponseType == ResponseTypes.Code),
            Mock.Of<IAuthorizationResponseBuilder>(b => b.ResponseType == ResponseTypes.Token),
            Mock.Of<IAuthorizationResponseBuilder>(b => b.ResponseType == ResponseTypes.IdToken),
        ];
        _validator = new FlowTypeValidator(logger.Object, processors);
    }

    private static AuthorizationValidationContext CreateContext(
        string[]? responseType,
        string[][]? allowedResponseTypes = null,
        string? responseMode = null,
        ClientSecurityProfile? securityProfile = null)
    {
        var request = new AuthorizationRequest
        {
            ClientId = ClientId,
            ResponseType = responseType,
            RedirectUri = new Uri("https://client.example.com/callback"),
            Scope = [Scopes.OpenId],
            ResponseMode = responseMode,
        };

        var clientInfo = new ClientInfo(ClientId)
        {
            AllowedResponseTypes = allowedResponseTypes ?? [[ResponseTypes.Code]],
            SecurityProfile = securityProfile,
        };

        return new AuthorizationValidationContext(request)
        {
            Clients = Mock.Of<IClientInfoProvider>(),
            ClientInfo = clientInfo,
        };
    }

    [Fact]
    public async Task ValidateAsync_CodeResponseType_ShouldDetectAuthorizationCodeFlow()
    {
        var context = CreateContext([ResponseTypes.Code], [[ResponseTypes.Code]]);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Equal(FlowTypes.AuthorizationCode, context.FlowType);
        Assert.Equal(ResponseModes.Query, context.ResponseMode);
    }

    [Fact]
    public async Task ValidateAsync_IdTokenResponseType_ShouldDetectImplicitFlow()
    {
        var context = CreateContext([ResponseTypes.IdToken], [[ResponseTypes.IdToken]]);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Equal(FlowTypes.Implicit, context.FlowType);
        Assert.Equal(ResponseModes.Fragment, context.ResponseMode);
    }

    [Fact]
    public async Task ValidateAsync_TokenResponseType_ShouldDetectImplicitFlow()
    {
        var context = CreateContext([ResponseTypes.Token], [[ResponseTypes.Token]]);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Equal(FlowTypes.Implicit, context.FlowType);
        Assert.Equal(ResponseModes.Fragment, context.ResponseMode);
    }

    [Fact]
    public async Task ValidateAsync_IdTokenTokenResponseType_ShouldDetectImplicitFlow()
    {
        var context = CreateContext(
            [ResponseTypes.IdToken, ResponseTypes.Token],
            [[ResponseTypes.IdToken, ResponseTypes.Token]]);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Equal(FlowTypes.Implicit, context.FlowType);
        Assert.Equal(ResponseModes.Fragment, context.ResponseMode);
    }

    [Fact]
    public async Task ValidateAsync_CodeIdTokenResponseType_ShouldDetectHybridFlow()
    {
        var context = CreateContext(
            [ResponseTypes.Code, ResponseTypes.IdToken],
            [[ResponseTypes.Code, ResponseTypes.IdToken]]);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Equal(FlowTypes.Hybrid, context.FlowType);
        Assert.Equal(ResponseModes.Fragment, context.ResponseMode);
    }

    [Fact]
    public async Task ValidateAsync_CodeTokenResponseType_ShouldDetectHybridFlow()
    {
        var context = CreateContext(
            [ResponseTypes.Code, ResponseTypes.Token],
            [[ResponseTypes.Code, ResponseTypes.Token]]);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Equal(FlowTypes.Hybrid, context.FlowType);
        Assert.Equal(ResponseModes.Fragment, context.ResponseMode);
    }

    [Fact]
    public async Task ValidateAsync_CodeIdTokenTokenResponseType_ShouldDetectHybridFlow()
    {
        var context = CreateContext(
            [ResponseTypes.Code, ResponseTypes.IdToken, ResponseTypes.Token],
            [[ResponseTypes.Code, ResponseTypes.IdToken, ResponseTypes.Token]]);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Equal(FlowTypes.Hybrid, context.FlowType);
        Assert.Equal(ResponseModes.Fragment, context.ResponseMode);
    }

    // RFC 6749 section 4.1.2.1: a missing REQUIRED parameter is invalid_request.
    [Fact]
    public async Task ValidateAsync_NullResponseType_ShouldReturnError()
    {
        var context = CreateContext(null, [[ResponseTypes.Code]]);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRequest, result.Error);
        Assert.Equal(ResponseModes.Query, context.ResponseMode);
    }

    [Fact]
    public async Task ValidateAsync_EmptyResponseType_ShouldReturnError()
    {
        var context = CreateContext([], [[ResponseTypes.Code]]);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRequest, result.Error);
    }

    [Fact]
    public async Task ValidateAsync_UnknownResponseType_ShouldReturnError()
    {
        var context = CreateContext(["unknown"], [["unknown"]]);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.UnsupportedResponseType, result.Error);
        Assert.Contains("not supported", result.ErrorDescription);
    }

    // RFC 6749 sections 4.1.2.1 and 4.2.2.1 give unauthorized_client, and OAuth 2.0 Multiple Response Types
    // section 5 puts the error of a fragment-encoded response_type in the fragment.
    [Fact]
    public async Task ValidateAsync_ResponseTypeNotAllowedForClient_ShouldReturnError()
    {
        var context = CreateContext([ResponseTypes.IdToken], [[ResponseTypes.Code]]);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.UnauthorizedClient, result.Error);
        Assert.Equal(ResponseModes.Fragment, context.ResponseMode);
    }

    [Fact]
    public async Task ValidateAsync_ResponseTypeMatchesClientConfiguration_ShouldSucceed()
    {
        var context = CreateContext(
            [ResponseTypes.IdToken],
            [[ResponseTypes.Code], [ResponseTypes.IdToken]]);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Equal(FlowTypes.Implicit, context.FlowType);
    }

    [Fact]
    public async Task ValidateAsync_ResponseTypeInDifferentOrder_ShouldSucceed()
    {
        var context = CreateContext(
            [ResponseTypes.Token, ResponseTypes.IdToken],
            [[ResponseTypes.IdToken, ResponseTypes.Token]]);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Equal(FlowTypes.Implicit, context.FlowType);
    }

    // RFC 6749 section 3.1.1: response_type values are case-sensitive, so the support gate refuses CODE.
    [Fact]
    public async Task ValidateAsync_UppercaseResponseType_ShouldFailServerLevelSupportGate()
    {
        var context = CreateContext(["CODE"], [["CODE"]]);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.UnsupportedResponseType, result.Error);
    }

    // The server-level support gate wins over the client's AllowedResponseTypes: OAuth 2.1 section 1.4 deprecates
    // the Implicit grant, so the library default issues no token from the authorization endpoint.
    [Theory]
    [InlineData(ResponseTypes.Token)]
    [InlineData(ResponseTypes.IdToken)]
    public async Task ValidateAsync_ImplicitResponseType_WhenImplicitFlowDisabled_FailsWithUnsupportedResponseType(
        string implicitResponseType)
    {
        var logger = new Mock<ILogger<FlowTypeValidator>>(MockBehavior.Loose);
        IAuthorizationResponseBuilder[] codeOnlyProcessors =
        [
            Mock.Of<IAuthorizationResponseBuilder>(p => p.ResponseType == ResponseTypes.Code),
        ];
        var validator = new FlowTypeValidator(logger.Object, codeOnlyProcessors);

        // Client is configured to allow the implicit response type, so without the server-level
        // gate the request would proceed past ResponseTypeAllowed.
        var context = CreateContext([implicitResponseType], [[implicitResponseType]]);

        var result = await validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.UnsupportedResponseType, result.Error);
    }

    [Theory]
    [InlineData(ResponseTypes.Code, ResponseTypes.Token)]
    [InlineData(ResponseTypes.Code, ResponseTypes.IdToken)]
    [InlineData(ResponseTypes.Token, ResponseTypes.IdToken)]
    [InlineData(ResponseTypes.Code, ResponseTypes.Token, ResponseTypes.IdToken)]
    public async Task ValidateAsync_HybridResponseType_WhenImplicitFlowDisabled_FailsWithUnsupportedResponseType(
        params string[] hybridResponseType)
    {
        var logger = new Mock<ILogger<FlowTypeValidator>>(MockBehavior.Loose);
        IAuthorizationResponseBuilder[] codeOnlyProcessors =
        [
            Mock.Of<IAuthorizationResponseBuilder>(p => p.ResponseType == ResponseTypes.Code),
        ];
        var validator = new FlowTypeValidator(logger.Object, codeOnlyProcessors);

        var context = CreateContext(hybridResponseType, [hybridResponseType]);

        var result = await validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.UnsupportedResponseType, result.Error);
    }

    [Fact]
    public async Task ValidateAsync_DuplicateResponseType_ShouldSucceedAfterDeduplication()
    {
        var context = CreateContext(
            [ResponseTypes.Code, ResponseTypes.Code],
            [[ResponseTypes.Code]]);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Equal(FlowTypes.AuthorizationCode, context.FlowType);
    }

    [Fact]
    public async Task ValidateAsync_ErrorResponse_ShouldSetDefaultResponseMode()
    {
        var context = CreateContext(null, [[ResponseTypes.Code]]);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ResponseModes.Query, context.ResponseMode);
    }

    [Fact]
    public async Task ValidateAsync_WithExplicitResponseMode_ShouldSetDefaultResponseMode()
    {
        var context = CreateContext(
            [ResponseTypes.Code],
            [[ResponseTypes.Code]],
            responseMode: ResponseModes.Fragment);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Equal(FlowTypes.AuthorizationCode, context.FlowType);
        // FlowTypeValidator always sets default response_mode based on flow type
        Assert.Equal(ResponseModes.Query, context.ResponseMode);
    }

    [Fact]
    public async Task ValidateAsync_ClientWithMultipleAllowedResponseTypes_ShouldAcceptAll()
    {
        var allowedResponseTypes = new[]
        {
            new[] { ResponseTypes.Code },
            new[] { ResponseTypes.IdToken },
            new[] { ResponseTypes.Code, ResponseTypes.IdToken },
        };

        var context1 = CreateContext([ResponseTypes.Code], allowedResponseTypes);
        var result1 = await _validator.ValidateAsync(SingleIssuer.Tenant, context1);
        Assert.Null(result1);
        Assert.Equal(FlowTypes.AuthorizationCode, context1.FlowType);

        var context2 = CreateContext([ResponseTypes.IdToken], allowedResponseTypes);
        var result2 = await _validator.ValidateAsync(SingleIssuer.Tenant, context2);
        Assert.Null(result2);
        Assert.Equal(FlowTypes.Implicit, context2.FlowType);

        var context3 = CreateContext([ResponseTypes.Code, ResponseTypes.IdToken], allowedResponseTypes);
        var result3 = await _validator.ValidateAsync(SingleIssuer.Tenant, context3);
        Assert.Null(result3);
        Assert.Equal(FlowTypes.Hybrid, context3.FlowType);
    }

    // The code-only request carries no fragment-encoded value, so the error stays in the query.
    [Fact]
    public async Task ValidateAsync_ResponseTypeSubsetNotAllowed_ShouldReturnError()
    {
        var context = CreateContext(
            [ResponseTypes.Code],
            [[ResponseTypes.Code, ResponseTypes.IdToken]]);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.UnauthorizedClient, result.Error);
        Assert.Equal(ResponseModes.Query, context.ResponseMode);
    }

    // OAuth 2.0 Multiple Response Types section 5: a rejected hybrid request gets its error in the fragment,
    // even when the server-level support gate rejects it.
    [Fact]
    public async Task ValidateAsync_TokenBearingResponseTypeRejected_ShouldDefaultErrorModeToFragment()
    {
        var logger = new Mock<ILogger<FlowTypeValidator>>(MockBehavior.Loose);
        IAuthorizationResponseBuilder[] codeOnlyProcessors =
        [
            Mock.Of<IAuthorizationResponseBuilder>(p => p.ResponseType == ResponseTypes.Code),
        ];
        var validator = new FlowTypeValidator(logger.Object, codeOnlyProcessors);
        var context = CreateContext(
            [ResponseTypes.Code, ResponseTypes.Token],
            [[ResponseTypes.Code, ResponseTypes.Token]]);

        var result = await validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.UnsupportedResponseType, result.Error);
        Assert.Equal(ResponseModes.Fragment, context.ResponseMode);
    }

    [Fact]
    public async Task ValidateAsync_ErrorResponse_ShouldIncludeErrorDescription()
    {
        var context = CreateContext(null, [[ResponseTypes.Code]]);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.NotNull(result.ErrorDescription);
        Assert.NotEmpty(result.ErrorDescription);
    }

    [Fact]
    public async Task ValidateAsync_OnError_ShouldReturnErrorWithoutSettingFlowType()
    {
        var context = CreateContext(null, [[ResponseTypes.Code]]);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRequest, result.Error);
        // context.FlowType is not asserted: it throws when not set.
    }

    [Fact]
    public async Task ValidateAsync_Fapi2CodeResponseType_ShouldSucceed()
    {
        var context = CreateContext(
            [ResponseTypes.Code],
            [[ResponseTypes.Code]],
            securityProfile: ClientSecurityProfile.Fapi2);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Equal(FlowTypes.AuthorizationCode, context.FlowType);
    }

    // FAPI 2.0 permits code only, and the client's AllowedResponseTypes cannot widen it.
    [Theory]
    [InlineData(ResponseTypes.IdToken)]
    [InlineData(ResponseTypes.Token)]
    public async Task ValidateAsync_Fapi2ImplicitResponseType_EvenWhenAllowed_ShouldReturnError(
        string implicitResponseType)
    {
        var context = CreateContext(
            [implicitResponseType],
            [[implicitResponseType]],
            securityProfile: ClientSecurityProfile.Fapi2);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.UnauthorizedClient, result.Error);
        Assert.Contains("security profile", result.ErrorDescription, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task ValidateAsync_Fapi2HybridResponseType_ShouldReturnError()
    {
        var context = CreateContext(
            [ResponseTypes.Code, ResponseTypes.IdToken],
            [[ResponseTypes.Code, ResponseTypes.IdToken]],
            securityProfile: ClientSecurityProfile.Fapi2);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.UnauthorizedClient, result.Error);
        Assert.Contains("security profile", result.ErrorDescription, StringComparison.OrdinalIgnoreCase);
    }

    private static FlowTypeValidator AllFlowsValidator()
    {
        var logger = new Mock<ILogger<FlowTypeValidator>>(MockBehavior.Loose);
        IAuthorizationResponseBuilder[] processors =
        [
            Mock.Of<IAuthorizationResponseBuilder>(b => b.ResponseType == ResponseTypes.Code),
            Mock.Of<IAuthorizationResponseBuilder>(b => b.ResponseType == ResponseTypes.Token),
            Mock.Of<IAuthorizationResponseBuilder>(b => b.ResponseType == ResponseTypes.IdToken),
        ];
        return new FlowTypeValidator(logger.Object, processors);
    }

    [Fact]
    public async Task ValidateAsync_GlobalDefaultFapi2_RejectsImplicitForUnprofiledClient()
    {
        var validator = AllFlowsValidator();
        var context = CreateContext([ResponseTypes.IdToken], [[ResponseTypes.IdToken]], securityProfile: null);

        var result = await validator.ValidateAsync(new TestIssuer { DefaultSecurityProfile = ClientSecurityProfile.Fapi2 }.ToTenant(), context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.UnauthorizedClient, result.Error);
        Assert.Contains("security profile", result.ErrorDescription, StringComparison.OrdinalIgnoreCase);
    }

    // A None profile does not lift a server-wide FAPI 2.0 default: the profile permits code alone, of every client.
    [Fact]
    public async Task ValidateAsync_ExplicitNoneUnderGlobalDefaultFapi2_StillRefusesImplicit()
    {
        var validator = AllFlowsValidator();
        var context = CreateContext(
            [ResponseTypes.IdToken],
            [[ResponseTypes.IdToken]],
            securityProfile: ClientSecurityProfile.None);

        var result = await validator.ValidateAsync(new TestIssuer { DefaultSecurityProfile = ClientSecurityProfile.Fapi2 }.ToTenant(), context);

        Assert.NotNull(result);
        Assert.Contains("security profile", result.ErrorDescription, StringComparison.OrdinalIgnoreCase);
    }

    // A FAPI 2.0 tenant admits a client registering no response type, as it never uses the authorization
    // endpoint, which therefore stays closed to it.
    [Fact]
    public async Task ValidateAsync_Fapi2_ClientRegisteringNoResponseType_IsRefusedTheCode()
    {
        var context = CreateContext([ResponseTypes.Code], []);

        var result = await _validator.ValidateAsync(
            new TestIssuer { DefaultSecurityProfile = ClientSecurityProfile.Fapi2 }.ToTenant(), context);

        Assert.Equal(ErrorCodes.UnauthorizedClient, result?.Error);
    }

    private static FlowTypeValidator NoneEnabledValidator()
    {
        var logger = new Mock<ILogger<FlowTypeValidator>>(MockBehavior.Loose);
        IAuthorizationResponseBuilder[] processors =
        [
            Mock.Of<IAuthorizationResponseBuilder>(b => b.ResponseType == ResponseTypes.Code),
            Mock.Of<IAuthorizationResponseBuilder>(b => b.ResponseType == ResponseTypes.None),
        ];
        return new FlowTypeValidator(logger.Object, processors);
    }

    // OAuth 2.0 Multiple Response Type Encoding Practices section 4: none is its own flow, with query by default.
    [Fact]
    public async Task ValidateAsync_NoneResponseType_WhenEnabled_ShouldDetectNoneFlow()
    {
        var validator = NoneEnabledValidator();
        var context = CreateContext([ResponseTypes.None], [[ResponseTypes.None]]);

        var result = await validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Equal(FlowTypes.None, context.FlowType);
        Assert.Equal(ResponseModes.Query, context.ResponseMode);
    }

    // OAuth 2.0 Multiple Response Type Encoding Practices section 4: none MUST stand alone.
    [Fact]
    public async Task ValidateAsync_NoneCombinedWithCode_ShouldReturnError()
    {
        var validator = NoneEnabledValidator();
        var context = CreateContext(
            [ResponseTypes.None, ResponseTypes.Code],
            [[ResponseTypes.None, ResponseTypes.Code]]);

        var result = await validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.UnsupportedResponseType, result.Error);
    }

    [Fact]
    public async Task ValidateAsync_NoneResponseType_WhenDisabled_FailsWithUnsupportedResponseType()
    {
        // The shared _validator registers only Code/Token/IdToken (no None).
        var context = CreateContext([ResponseTypes.None], [[ResponseTypes.None]]);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.UnsupportedResponseType, result.Error);
    }

    // FAPI 2.0 Security Profile section 5.3.2.2 requires response_type code, which Message Signing keeps
    // (its section 5). FAPI 1.0 Part 2 section 5.2.2 refuses none too, as a response nothing signs.
    [Theory]
    [InlineData(ClientSecurityProfile.Fapi2, ErrorCodes.UnauthorizedClient)]
    [InlineData(ClientSecurityProfile.Fapi2SignedAuthorizationRequests, ErrorCodes.UnauthorizedClient)]
    [InlineData(ClientSecurityProfile.Fapi2SignedAuthorizationResponses, ErrorCodes.UnauthorizedClient)]
    [InlineData(ClientSecurityProfile.Fapi2MessageSigning, ErrorCodes.UnauthorizedClient)]
    [InlineData(ClientSecurityProfile.Fapi1Advanced, ErrorCodes.UnsupportedResponseType)]
    [InlineData(ClientSecurityProfile.None, null)]
    public async Task ValidateAsync_NoneResponseType_UnderAProfile(ClientSecurityProfile profile, string? expectedError)
    {
        var context = CreateContext(
            [ResponseTypes.None],
            [[ResponseTypes.Code], [ResponseTypes.None]],
            securityProfile: profile);

        var result = await NoneEnabledValidator().ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Equal(expectedError, result?.Error);
    }

    // RFC 6749 section 4.1.2.1 reserves unsupported_response_type for an unsupported value. A repeated code part
    // is not the value code, so the profile refuses it even for a client registered for code.
    [Theory]
    [InlineData(new[] { "unknown" }, ErrorCodes.UnsupportedResponseType)]
    [InlineData(new[] { ResponseTypes.Code, "unknown" }, ErrorCodes.UnsupportedResponseType)]
    [InlineData(new[] { ResponseTypes.Code, ResponseTypes.Code }, ErrorCodes.UnauthorizedClient)]
    public async Task ValidateAsync_Fapi2_ResponseTypeOtherThanCode(string[] responseType, string expectedError)
    {
        var context = CreateContext(responseType, [responseType.Distinct().ToArray()], securityProfile: ClientSecurityProfile.Fapi2);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Equal(expectedError, result?.Error);
    }

    // FAPI 1.0 Part 2 section 5.2.2: the server "shall require the response_type value code id_token, or the
    // response_type value code in conjunction with the response_mode value jwt".
    [Theory]
    [InlineData(new[] { ResponseTypes.Code }, null, ErrorCodes.InvalidRequest)]
    [InlineData(new[] { ResponseTypes.Code }, ResponseModes.Query, ErrorCodes.InvalidRequest)]
    [InlineData(new[] { ResponseTypes.Code }, ResponseModes.QueryJwt, ErrorCodes.InvalidRequest)]
    [InlineData(new[] { ResponseTypes.Code, ResponseTypes.Token }, null, ErrorCodes.UnsupportedResponseType)]
    [InlineData(new[] { ResponseTypes.Code, ResponseTypes.IdToken, ResponseTypes.Token }, null, ErrorCodes.UnsupportedResponseType)]
    [InlineData(new[] { ResponseTypes.IdToken }, null, ErrorCodes.UnsupportedResponseType)]
    [InlineData(new[] { ResponseTypes.Code }, ResponseModes.Jwt, null)]
    [InlineData(new[] { ResponseTypes.Code, ResponseTypes.IdToken }, null, null)]
    [InlineData(new[] { ResponseTypes.IdToken, ResponseTypes.Code }, ResponseModes.Fragment, null)]
    public async Task ValidateAsync_Fapi1Advanced_AdmitsOnlyASignedResponse(
        string[] responseType, string? responseMode, string? expectedError)
    {
        var context = CreateContext(
            responseType,
            [responseType],
            responseMode,
            securityProfile: ClientSecurityProfile.Fapi1Advanced);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Equal(expectedError, result?.Error);
    }

    // Code with the JWT response mode is what both profiles leave: FAPI 2.0 refuses code id_token,
    // and FAPI 1.0 Advanced refuses plain code.
    [Fact]
    public async Task ValidateAsync_BothFapiProfiles_AdmitCodeWithTheJwtResponseMode()
    {
        var context = CreateContext(
            [ResponseTypes.Code],
            [[ResponseTypes.Code]],
            ResponseModes.Jwt,
            securityProfile: ClientSecurityProfile.Fapi1Advanced);
        var fapi2Tenant = new TestIssuer { DefaultSecurityProfile = ClientSecurityProfile.Fapi2 }.ToTenant();

        Assert.Null(await _validator.ValidateAsync(fapi2Tenant, context));
    }

    // FAPI 2.0 Message Signing section 5.4.1: the server shall "support, require use of, and issue signed
    // authorization responses via JWT Secured Authorization Response Mode for OAuth 2.0 [JARM]".
    [Theory]
    [InlineData(ClientSecurityProfile.Fapi2SignedAuthorizationResponses, ResponseModes.Jwt, null)]
    [InlineData(ClientSecurityProfile.Fapi2SignedAuthorizationResponses, ResponseModes.QueryJwt, null)]
    [InlineData(ClientSecurityProfile.Fapi2SignedAuthorizationResponses, ResponseModes.FragmentJwt, null)]
    [InlineData(ClientSecurityProfile.Fapi2SignedAuthorizationResponses, ResponseModes.FormPostJwt, null)]
    [InlineData(ClientSecurityProfile.Fapi2SignedAuthorizationResponses, null, ErrorCodes.InvalidRequest)]
    [InlineData(ClientSecurityProfile.Fapi2SignedAuthorizationResponses, ResponseModes.Query, ErrorCodes.InvalidRequest)]
    [InlineData(ClientSecurityProfile.Fapi2SignedAuthorizationResponses, ResponseModes.FormPost, ErrorCodes.InvalidRequest)]
    [InlineData(ClientSecurityProfile.Fapi2MessageSigning, ResponseModes.FormPostJwt, null)]
    [InlineData(ClientSecurityProfile.Fapi2MessageSigning, ResponseModes.Query, ErrorCodes.InvalidRequest)]
    [InlineData(ClientSecurityProfile.Fapi2SignedAuthorizationRequests, ResponseModes.Query, null)]
    public async Task ValidateAsync_MessageSigning_AdmitsCodeInAnyJarmMode(
        ClientSecurityProfile profile, string? responseMode, string? expectedError)
    {
        var context = CreateContext(
            [ResponseTypes.Code],
            [[ResponseTypes.Code]],
            responseMode,
            securityProfile: profile);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Equal(expectedError, result?.Error);
    }

    // The signed-response profile keeps the Security Profile, which refuses code id_token.
    [Fact]
    public async Task ValidateAsync_SignedAuthorizationResponses_RefusesCodeIdToken()
    {
        var context = CreateContext(
            [ResponseTypes.Code, ResponseTypes.IdToken],
            [[ResponseTypes.Code, ResponseTypes.IdToken]],
            ResponseModes.FragmentJwt,
            securityProfile: ClientSecurityProfile.Fapi2SignedAuthorizationResponses);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Equal(ErrorCodes.UnauthorizedClient, result?.Error);
    }

    // RFC 8252 section 8.2 has the implicit flow NOT RECOMMENDED for native apps and RFC 9700 section 2.1.2 prefers
    // tokens from the token endpoint, so a client from a host's own store is refused too.
    [Theory]
    [InlineData(false, ResponseTypes.Token)]
    [InlineData(false, ResponseTypes.IdToken)]
    [InlineData(false, ResponseTypes.IdToken, ResponseTypes.Token)]
    [InlineData(false, ResponseTypes.Code, ResponseTypes.Token)]
    [InlineData(false, ResponseTypes.Code, ResponseTypes.IdToken, ResponseTypes.Token)]
    [InlineData(true, ResponseTypes.Code, ResponseTypes.IdToken)]
    [InlineData(true, ResponseTypes.Code)]
    public async Task ValidateAsync_ANativeApp_IsServedOnlyAResponseTypeWithACode(bool served, params string[] responseType)
    {
        var context = CreateContext(responseType, [responseType]);
        context.ClientInfo.ApplicationType = ApplicationTypes.Native;

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Equal(served ? null : ErrorCodes.UnauthorizedClient, result?.Error);
    }
}
