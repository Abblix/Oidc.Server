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
using Microsoft.Extensions.Logging;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Authorization.Validation;

public class ResponseModeValidatorTests
{
    private const string ClientId = TestConstants.DefaultClientId;

    private readonly Mock<ILogger<ResponseModeValidator>> _logger;
    private readonly ResponseModeValidator _validator;

    public ResponseModeValidatorTests()
    {
        _logger = new Mock<ILogger<ResponseModeValidator>>();
        _logger.Setup(l => l.IsEnabled(It.IsAny<LogLevel>())).Returns(true);
        _validator = new ResponseModeValidator(_logger.Object);
    }

    private static AuthorizationValidationContext CreateContext(
        FlowTypes flowType,
        string? responseMode = null,
        string[]? allowedResponseModes = null,
        string defaultResponseMode = ResponseModes.Query)
    {
        var request = new AuthorizationRequest
        {
            ClientId = ClientId,
            ResponseType = [ResponseTypes.Code],
            RedirectUri = new Uri("https://client.example.com/callback"),
            Scope = [Scopes.OpenId],
            ResponseMode = responseMode,
        };

        var clientInfo = new ClientInfo(ClientId)
        {
            AllowedResponseModes = allowedResponseModes,
        };

        var context = new AuthorizationValidationContext(request)
        {
            Clients = Mock.Of<IClientInfoProvider>(),
            ClientInfo = clientInfo,
            FlowType = flowType,
            // FlowTypeValidator sets the flow default before this validator runs,
            // and the effective-mode check reads it when response_mode is omitted.
            ResponseMode = defaultResponseMode,
        };

        return context;
    }

    [Fact]
    public async Task ValidateAsync_AuthorizationCodeFlowWithQuery_ShouldSucceed()
    {
        var context = CreateContext(FlowTypes.AuthorizationCode, ResponseModes.Query);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Equal(ResponseModes.Query, context.ResponseMode);
    }

    [Fact]
    public async Task ValidateAsync_AuthorizationCodeFlowWithFragment_ShouldSucceed()
    {
        var context = CreateContext(FlowTypes.AuthorizationCode, ResponseModes.Fragment);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Equal(ResponseModes.Fragment, context.ResponseMode);
    }

    [Fact]
    public async Task ValidateAsync_AuthorizationCodeFlowWithFormPost_ShouldSucceed()
    {
        var context = CreateContext(FlowTypes.AuthorizationCode, ResponseModes.FormPost);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Equal(ResponseModes.FormPost, context.ResponseMode);
    }

    [Fact]
    public async Task ValidateAsync_ImplicitFlowWithFragment_ShouldSucceed()
    {
        var context = CreateContext(FlowTypes.Implicit, ResponseModes.Fragment);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Equal(ResponseModes.Fragment, context.ResponseMode);
    }

    [Fact]
    public async Task ValidateAsync_ImplicitFlowWithFormPost_ShouldSucceed()
    {
        var context = CreateContext(FlowTypes.Implicit, ResponseModes.FormPost);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Equal(ResponseModes.FormPost, context.ResponseMode);
    }

    [Fact]
    public async Task ValidateAsync_ImplicitFlowWithQuery_ShouldReturnError()
    {
        var context = CreateContext(FlowTypes.Implicit, ResponseModes.Query);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRequest, result.Error);
        Assert.Contains("not supported", result.ErrorDescription, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task ValidateAsync_HybridFlowWithFragment_ShouldSucceed()
    {
        var context = CreateContext(FlowTypes.Hybrid, ResponseModes.Fragment);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Equal(ResponseModes.Fragment, context.ResponseMode);
    }

    [Fact]
    public async Task ValidateAsync_HybridFlowWithFormPost_ShouldSucceed()
    {
        var context = CreateContext(FlowTypes.Hybrid, ResponseModes.FormPost);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Equal(ResponseModes.FormPost, context.ResponseMode);
    }

    [Fact]
    public async Task ValidateAsync_HybridFlowWithQuery_ShouldReturnError()
    {
        var context = CreateContext(FlowTypes.Hybrid, ResponseModes.Query);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRequest, result.Error);
    }

    [Fact]
    public async Task ValidateAsync_WithNullResponseMode_ShouldSucceed()
    {
        var context = CreateContext(FlowTypes.AuthorizationCode, responseMode: null);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithEmptyResponseMode_ShouldSucceed()
    {
        var context = CreateContext(FlowTypes.AuthorizationCode, responseMode: string.Empty);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithUnknownResponseMode_ShouldReturnError()
    {
        var context = CreateContext(FlowTypes.AuthorizationCode, responseMode: "custom_mode");

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRequest, result.Error);
    }

    [Fact]
    public async Task ValidateAsync_OnSuccess_ShouldUpdateContextResponseMode()
    {
        var context = CreateContext(FlowTypes.AuthorizationCode, ResponseModes.FormPost);
        Assert.Equal(ResponseModes.Query, context.ResponseMode);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Equal(ResponseModes.FormPost, context.ResponseMode);
    }

    [Fact]
    public async Task ValidateAsync_OnFailure_ShouldNotUpdateContextResponseMode()
    {
        var context = CreateContext(FlowTypes.Implicit, ResponseModes.Query);
        var originalMode = context.ResponseMode;

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(originalMode, context.ResponseMode);
    }

    [Fact]
    public async Task ValidateAsync_WithInvalidResponseMode_ShouldLogWarning()
    {
        var context = CreateContext(FlowTypes.Implicit, ResponseModes.Query);

        await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        _logger.Verify(
            x => x.Log(
                LogLevel.Warning,
                It.IsAny<EventId>(),
                It.Is<It.IsAnyType>((v, t) => v!.ToString()!.Contains("not compatible")),
                It.IsAny<Exception>(),
                It.IsAny<Func<It.IsAnyType, Exception?, string>>()),
            Times.Once);
    }

    [Fact]
    public async Task ValidateAsync_ErrorResponse_ShouldIncludeRedirectUri()
    {
        var redirectUri = new Uri("https://client.example.com/callback");
        var context = CreateContext(FlowTypes.Implicit, ResponseModes.Query);
        context.ValidRedirectUri = redirectUri;

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(redirectUri, result.RedirectUri);
    }

    [Fact]
    public async Task ValidateAsync_ErrorResponse_ShouldIncludeResponseMode()
    {
        var context = CreateContext(FlowTypes.Implicit, ResponseModes.Query);
        context.ResponseMode = ResponseModes.Fragment;

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ResponseModes.Fragment, result.ResponseMode);
    }

    [Fact]
    public async Task ValidateAsync_WithUppercaseResponseMode_ShouldReturnError()
    {
        var context = CreateContext(FlowTypes.AuthorizationCode, responseMode: "QUERY");

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRequest, result.Error);
    }

    [Fact]
    public async Task ValidateAsync_WithWhitespaceResponseMode_ShouldReturnError()
    {
        var context = CreateContext(FlowTypes.AuthorizationCode, responseMode: "   ");

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRequest, result.Error);
    }

    [Theory]
    [InlineData(ResponseModes.QueryJwt)]
    [InlineData(ResponseModes.FragmentJwt)]
    [InlineData(ResponseModes.FormPostJwt)]
    [InlineData(ResponseModes.Jwt)]
    public async Task ValidateAsync_AuthorizationCodeFlowWithJarmMode_ShouldSucceed(string responseMode)
    {
        var context = CreateContext(FlowTypes.AuthorizationCode, responseMode);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Equal(responseMode, context.ResponseMode);
    }

    [Fact]
    public async Task ValidateAsync_WithNullResponseMode_ShouldPreserveContextDefault()
    {
        var context = CreateContext(FlowTypes.AuthorizationCode, responseMode: null);
        var originalMode = context.ResponseMode;

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Equal(originalMode, context.ResponseMode);
    }

    // JARM section 2.3.1: the JWT does not exempt a response from keeping credentials out of the URL query,
    // so query.jwt is refused like query for the implicit and hybrid flows.
    [Theory]
    [InlineData(FlowTypes.AuthorizationCode, ResponseModes.Query, true)]
    [InlineData(FlowTypes.AuthorizationCode, ResponseModes.Fragment, true)]
    [InlineData(FlowTypes.AuthorizationCode, ResponseModes.FormPost, true)]
    [InlineData(FlowTypes.Implicit, ResponseModes.Query, false)]
    [InlineData(FlowTypes.Implicit, ResponseModes.Fragment, true)]
    [InlineData(FlowTypes.Implicit, ResponseModes.FormPost, true)]
    [InlineData(FlowTypes.Hybrid, ResponseModes.Query, false)]
    [InlineData(FlowTypes.Hybrid, ResponseModes.Fragment, true)]
    [InlineData(FlowTypes.Hybrid, ResponseModes.FormPost, true)]
    [InlineData(FlowTypes.None, ResponseModes.Query, true)]
    [InlineData(FlowTypes.None, ResponseModes.Fragment, true)]
    [InlineData(FlowTypes.None, ResponseModes.FormPost, true)]
    [InlineData(FlowTypes.Implicit, ResponseModes.QueryJwt, false)]
    [InlineData(FlowTypes.Implicit, ResponseModes.FragmentJwt, true)]
    [InlineData(FlowTypes.Implicit, ResponseModes.FormPostJwt, true)]
    [InlineData(FlowTypes.Implicit, ResponseModes.Jwt, true)]
    [InlineData(FlowTypes.Hybrid, ResponseModes.QueryJwt, false)]
    [InlineData(FlowTypes.Hybrid, ResponseModes.Jwt, true)]
    public async Task ValidateAsync_AllFlowTypesAndModes_ShouldValidateCorrectly(
        FlowTypes flowType,
        string responseMode,
        bool shouldSucceed)
    {
        var context = CreateContext(flowType, responseMode);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        if (shouldSucceed)
        {
            Assert.Null(result);
            Assert.Equal(responseMode, context.ResponseMode);
        }
        else
        {
            Assert.NotNull(result);
            Assert.Equal(ErrorCodes.InvalidRequest, result.Error);
        }
    }

    [Fact]
    public async Task ValidateAsync_ResponseModeWithTrailingWhitespace_ShouldFail()
    {
        var context = CreateContext(FlowTypes.AuthorizationCode, responseMode: "query ");

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        // No trimming, so "query " != "query"
        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRequest, result.Error);
    }

    [Fact]
    public async Task ValidateAsync_ClientAllowsMode_RequestUsesIt_ShouldSucceed()
    {
        var context = CreateContext(
            FlowTypes.AuthorizationCode,
            responseMode: ResponseModes.FormPost,
            allowedResponseModes: [ResponseModes.FormPost]);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Equal(ResponseModes.FormPost, context.ResponseMode);
    }

    // A client pinned to form_post must not be driven to another mode by a crafted request,
    // even one the flow allows.
    [Theory]
    [InlineData(ResponseModes.Fragment)]
    [InlineData(ResponseModes.Query)]
    public async Task ValidateAsync_ClientPinnedToFormPost_RequestsAnotherMode_ShouldReturnError(string requested)
    {
        var context = CreateContext(
            FlowTypes.AuthorizationCode,
            responseMode: requested,
            allowedResponseModes: [ResponseModes.FormPost]);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRequest, result.Error);
    }

    // Omitting response_mode must not bypass the pin: the request would otherwise inherit the flow default.
    [Fact]
    public async Task ValidateAsync_ClientPinnedToFormPost_RequestOmitsResponseMode_ShouldReturnError()
    {
        var context = CreateContext(
            FlowTypes.AuthorizationCode,
            responseMode: null,
            allowedResponseModes: [ResponseModes.FormPost],
            defaultResponseMode: ResponseModes.Query);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidRequest, result.Error);
    }

    [Fact]
    public async Task ValidateAsync_ClientAllowsDefault_RequestOmitsResponseMode_ShouldSucceed()
    {
        var context = CreateContext(
            FlowTypes.AuthorizationCode,
            responseMode: null,
            allowedResponseModes: [ResponseModes.Query, ResponseModes.FormPost],
            defaultResponseMode: ResponseModes.Query);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Equal(ResponseModes.Query, context.ResponseMode);
    }

    [Fact]
    public async Task ValidateAsync_ClientAllowedModesNull_ShouldImposeNoRestriction()
    {
        var context = CreateContext(
            FlowTypes.AuthorizationCode,
            responseMode: ResponseModes.Query,
            allowedResponseModes: null);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Equal(ResponseModes.Query, context.ResponseMode);
    }

    // An empty list is treated as unset, so it never bricks a client by permitting nothing.
    [Fact]
    public async Task ValidateAsync_ClientAllowedModesEmpty_ShouldImposeNoRestriction()
    {
        var context = CreateContext(
            FlowTypes.AuthorizationCode,
            responseMode: ResponseModes.Query,
            allowedResponseModes: []);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        Assert.Equal(ResponseModes.Query, context.ResponseMode);
    }

    [Fact]
    public async Task ValidateAsync_ModeRejectedByClientList_ShouldLogWarning()
    {
        var context = CreateContext(
            FlowTypes.AuthorizationCode,
            responseMode: ResponseModes.Fragment,
            allowedResponseModes: [ResponseModes.FormPost]);

        await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        _logger.Verify(
            x => x.Log(
                LogLevel.Warning,
                It.IsAny<EventId>(),
                It.Is<It.IsAnyType>((v, t) => v!.ToString()!.Contains("not allowed for the client")),
                It.IsAny<Exception>(),
                It.IsAny<Func<It.IsAnyType, Exception?, string>>()),
            Times.Once);
    }

    // A flow added to FlowTypes without a row would reach the loud default at request time instead of failing here.
    [Fact]
    public void DeliveryModesByFlow_CoversEveryFlowType()
    {
        foreach (var flowType in Enum.GetValues<FlowTypes>())
            Assert.True(
                ResponseModeValidator.DeliveryModesByFlow.ContainsKey(flowType),
                $"{nameof(ResponseModeValidator.DeliveryModesByFlow)} has no entry for {flowType}");
    }
}
