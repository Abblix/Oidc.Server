// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Linq;
using System;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.UserInfo;
using Abblix.Oidc.Server.Endpoints.UserInfo.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Abblix.Utils;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.UserInfo;

public class UserInfoHandlerTests
{
    private readonly Mock<IUserInfoRequestValidator> _validator;
    private readonly Mock<IUserInfoRequestProcessor> _processor;
    private readonly UserInfoHandler _handler;

    public UserInfoHandlerTests()
    {
        _validator = new Mock<IUserInfoRequestValidator>(MockBehavior.Strict);
        _processor = new Mock<IUserInfoRequestProcessor>(MockBehavior.Strict);
        _handler = new UserInfoHandler(_validator.Object, _processor.Object);
    }

    // RFC 9449 section 7.1: the challenge names the algorithms a new proof may use, those of the profile of the token's
    // client, on a processor's refusal as on a validator's
    [Fact]
    public async Task HandleAsync_AProcessorRefusal_NamesTheClientsDPoPAlgorithms()
    {
        var userInfoRequest = CreateUserInfoRequest();
        var validRequest = CreateValidUserInfoRequest(userInfoRequest);
        validRequest.ClientInfo.SecurityProfile = ClientSecurityProfile.Fapi2;
        _validator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, userInfoRequest, It.IsAny<ClientRequest>()))
            .ReturnsAsync(validRequest);
        _processor
            .Setup(p => p.ProcessAsync(TestTenant.Matched, validRequest))
            .ReturnsAsync(new OidcError(ErrorCodes.InvalidToken, "The user claims aren't found"));

        var result = await _handler.HandleAsync(SingleIssuer.Tenant, userInfoRequest, CreateClientRequest());

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(["ES256", "PS256"], error.DPoPAlgorithmsAdmitted!.Order(StringComparer.Ordinal));
    }

    // RFC 9449 section 7.2: the challenge of the scheme the token was presented with carries the error
    [Fact]
    public async Task HandleAsync_AValidatorRefusal_CarriesTheSchemeTheTokenWasPresentedWith()
    {
        var userInfoRequest = new UserInfoRequest();
        var clientRequest = new ClientRequest
        {
            AuthorizationHeaderLines = [$"{TokenTypes.DPoP} token"],
        };
        _validator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, userInfoRequest, clientRequest))
            .ReturnsAsync(new OidcError(ErrorCodes.InvalidToken, "The token is expired"));

        var result = await _handler.HandleAsync(SingleIssuer.Tenant, userInfoRequest, clientRequest);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(AccessTokenScheme.DPoP, error.PresentedScheme);
    }

    private static UserInfoRequest CreateUserInfoRequest() => new()
    {
        AccessTokenInForm = "access_token_value",
    };

    private static ClientRequest CreateClientRequest() => new()
    {
        ClientId = TestConstants.DefaultClientId,
    };

    private static ValidUserInfoRequest CreateValidUserInfoRequest(UserInfoRequest request)
    {
        var authSession = new Abblix.Oidc.Server.Features.UserAuthentication.AuthSession(
            "user_123",
            "session_123",
            TimeProvider.System.GetUtcNow(),
            "local");

        var authContext = new AuthorizationContext(
            TestConstants.DefaultClientId,
            [TestConstants.DefaultScope, Scopes.Profile],
            null);

        var clientInfo = new ClientInfo(TestConstants.DefaultClientId);

        return new ValidUserInfoRequest(request, authSession, authContext, clientInfo);
    }

    private static UserInfoFoundResponse CreateUserInfoFoundResponse()
    {
        var user = new JsonObject
        {
            ["sub"] = "user_123",
            ["name"] = "John Doe",
            ["email"] = "john@example.com"
        };

        return new UserInfoFoundResponse(
            user,
            new ClientInfo(TestConstants.DefaultClientId),
            "https://issuer.example.com");
    }

    [Fact]
    public async Task HandleAsync_SuccessfulFlow_ShouldReturnUserInfo()
    {
        var userInfoRequest = CreateUserInfoRequest();
        var clientRequest = CreateClientRequest();
        var validRequest = CreateValidUserInfoRequest(userInfoRequest);
        var userInfoFound = CreateUserInfoFoundResponse();

        _validator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, userInfoRequest, clientRequest))
            .ReturnsAsync((Result<ValidUserInfoRequest, OidcError>)(validRequest));

        _processor
            .Setup(p => p.ProcessAsync(TestTenant.Matched, validRequest))
            .ReturnsAsync((Result<UserInfoFoundResponse, OidcError>)(userInfoFound));

        var result = await _handler.HandleAsync(SingleIssuer.Tenant, userInfoRequest, clientRequest);

        Assert.True(result.TryGetSuccess(out var response));
        Assert.Equal(userInfoFound with { PresentedScheme = AccessTokenScheme.Bearer }, response);
        _validator.Verify(v => v.ValidateAsync(TestTenant.Matched, userInfoRequest, clientRequest), Times.Once);
        _processor.Verify(p => p.ProcessAsync(TestTenant.Matched, validRequest), Times.Once);
    }

    [Fact]
    public async Task HandleAsync_ValidationError_ShouldReturnError()
    {
        var userInfoRequest = CreateUserInfoRequest();
        var clientRequest = CreateClientRequest();
        var error = new OidcError(
            ErrorCodes.InvalidToken,
            "Access token is invalid or expired");

        _validator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, userInfoRequest, clientRequest))
            .ReturnsAsync((Result<ValidUserInfoRequest, OidcError>)(error));

        var result = await _handler.HandleAsync(SingleIssuer.Tenant, userInfoRequest, clientRequest);

        Assert.True(result.TryGetFailure(out var failure));
        Assert.Equal(error with { PresentedScheme = AccessTokenScheme.Bearer }, failure);
        _validator.Verify(v => v.ValidateAsync(TestTenant.Matched, userInfoRequest, clientRequest), Times.Once);
        _processor.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task HandleAsync_ProcessingError_ShouldReturnError()
    {
        var userInfoRequest = CreateUserInfoRequest();
        var clientRequest = CreateClientRequest();
        var validRequest = CreateValidUserInfoRequest(userInfoRequest);
        var error = new OidcError(
            ErrorCodes.ServerError,
            "Failed to retrieve user information");

        _validator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, userInfoRequest, clientRequest))
            .ReturnsAsync((Result<ValidUserInfoRequest, OidcError>)(validRequest));

        _processor
            .Setup(p => p.ProcessAsync(TestTenant.Matched, validRequest))
            .ReturnsAsync((Result<UserInfoFoundResponse, OidcError>)(error));

        var result = await _handler.HandleAsync(SingleIssuer.Tenant, userInfoRequest, clientRequest);

        Assert.True(result.TryGetFailure(out var failure));
        Assert.Equal(error with { PresentedScheme = AccessTokenScheme.Bearer }, failure with { DPoPAlgorithmsAdmitted = null, SecurityProfile = null });
        _validator.Verify(v => v.ValidateAsync(TestTenant.Matched, userInfoRequest, clientRequest), Times.Once);
        _processor.Verify(p => p.ProcessAsync(TestTenant.Matched, validRequest), Times.Once);
    }

    [Fact]
    public async Task HandleAsync_ShouldPassValidatedRequestToProcessor()
    {
        var userInfoRequest = CreateUserInfoRequest();
        var clientRequest = CreateClientRequest();
        var validRequest = CreateValidUserInfoRequest(userInfoRequest);
        var userInfoFound = CreateUserInfoFoundResponse();

        _validator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, userInfoRequest, clientRequest))
            .ReturnsAsync((Result<ValidUserInfoRequest, OidcError>)(validRequest));

        _processor
            .Setup(p => p.ProcessAsync(TestTenant.Matched, It.Is<ValidUserInfoRequest>(r => r == validRequest)))
            .ReturnsAsync((Result<UserInfoFoundResponse, OidcError>)(userInfoFound));

        await _handler.HandleAsync(SingleIssuer.Tenant, userInfoRequest, clientRequest);

        _processor.Verify(p => p.ProcessAsync(TestTenant.Matched, validRequest), Times.Once);
    }

    [Fact]
    public async Task HandleAsync_ShouldCallValidatorBeforeProcessor()
    {
        var userInfoRequest = CreateUserInfoRequest();
        var clientRequest = CreateClientRequest();
        var validRequest = CreateValidUserInfoRequest(userInfoRequest);
        var userInfoFound = CreateUserInfoFoundResponse();

        var callOrder = new System.Collections.Generic.List<string>();

        _validator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, userInfoRequest, clientRequest))
            .ReturnsAsync(() =>
            {
                callOrder.Add("validate");
                return (Result<ValidUserInfoRequest, OidcError>)(validRequest);
            });

        _processor
            .Setup(p => p.ProcessAsync(TestTenant.Matched, validRequest))
            .ReturnsAsync(() =>
            {
                callOrder.Add("process");
                return (Result<UserInfoFoundResponse, OidcError>)(userInfoFound);
            });

        await _handler.HandleAsync(SingleIssuer.Tenant, userInfoRequest, clientRequest);

        Assert.Equal(2, callOrder.Count);
        Assert.Equal("validate", callOrder[0]);
        Assert.Equal("process", callOrder[1]);
    }

    [Fact]
    public async Task HandleAsync_OnError_ShouldIncludeErrorCode()
    {
        var userInfoRequest = CreateUserInfoRequest();
        var clientRequest = CreateClientRequest();
        var error = new OidcError(
            ErrorCodes.InvalidToken,
            "Access token is invalid");

        _validator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, userInfoRequest, clientRequest))
            .ReturnsAsync((Result<ValidUserInfoRequest, OidcError>)(error));

        var result = await _handler.HandleAsync(SingleIssuer.Tenant, userInfoRequest, clientRequest);

        Assert.True(result.TryGetFailure(out var failure));
        Assert.NotNull(failure.Error);
        Assert.NotEmpty(failure.Error);
        Assert.Equal(ErrorCodes.InvalidToken, failure.Error);
    }

    [Fact]
    public async Task HandleAsync_ShouldCallValidatorWithBothRequests()
    {
        var userInfoRequest = CreateUserInfoRequest();
        var clientRequest = CreateClientRequest();
        var error = new OidcError(ErrorCodes.InvalidRequest, "Invalid request");

        _validator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, userInfoRequest, clientRequest))
            .ReturnsAsync((Result<ValidUserInfoRequest, OidcError>)(error));

        await _handler.HandleAsync(SingleIssuer.Tenant, userInfoRequest, clientRequest);

        _validator.Verify(
            v => v.ValidateAsync(
                TestTenant.Matched,
                It.Is<UserInfoRequest>(r => r == userInfoRequest),
                It.Is<ClientRequest>(r => r == clientRequest)),
            Times.Once);
    }

    [Fact]
    public async Task HandleAsync_WhenValidationFails_ShouldNotCallProcessor()
    {
        var userInfoRequest = CreateUserInfoRequest();
        var clientRequest = CreateClientRequest();
        var error = new OidcError(ErrorCodes.InvalidToken, "Token not authorized");

        _validator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, userInfoRequest, clientRequest))
            .ReturnsAsync((Result<ValidUserInfoRequest, OidcError>)(error));

        await _handler.HandleAsync(SingleIssuer.Tenant, userInfoRequest, clientRequest);

        _processor.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task HandleAsync_OnSuccess_ShouldReturnUserClaims()
    {
        var userInfoRequest = CreateUserInfoRequest();
        var clientRequest = CreateClientRequest();
        var validRequest = CreateValidUserInfoRequest(userInfoRequest);
        var userInfoFound = CreateUserInfoFoundResponse();

        _validator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, userInfoRequest, clientRequest))
            .ReturnsAsync((Result<ValidUserInfoRequest, OidcError>)(validRequest));

        _processor
            .Setup(p => p.ProcessAsync(TestTenant.Matched, validRequest))
            .ReturnsAsync((Result<UserInfoFoundResponse, OidcError>)(userInfoFound));

        var result = await _handler.HandleAsync(SingleIssuer.Tenant, userInfoRequest, clientRequest);

        Assert.True(result.TryGetSuccess(out var response));
        Assert.NotNull(response.User);
        Assert.Equal("user_123", response.User["sub"]?.GetValue<string>());
    }

    [Fact]
    public async Task HandleAsync_OnSuccess_ShouldReturnIssuer()
    {
        var userInfoRequest = CreateUserInfoRequest();
        var clientRequest = CreateClientRequest();
        var validRequest = CreateValidUserInfoRequest(userInfoRequest);
        var userInfoFound = CreateUserInfoFoundResponse();

        _validator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, userInfoRequest, clientRequest))
            .ReturnsAsync((Result<ValidUserInfoRequest, OidcError>)(validRequest));

        _processor
            .Setup(p => p.ProcessAsync(TestTenant.Matched, validRequest))
            .ReturnsAsync((Result<UserInfoFoundResponse, OidcError>)(userInfoFound));

        var result = await _handler.HandleAsync(SingleIssuer.Tenant, userInfoRequest, clientRequest);

        Assert.True(result.TryGetSuccess(out var response));
        Assert.NotNull(response.Issuer);
        Assert.Equal("https://issuer.example.com", response.Issuer);
    }
}
