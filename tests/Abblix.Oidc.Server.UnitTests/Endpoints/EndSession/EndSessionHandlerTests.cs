// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.EndSession;
using Abblix.Oidc.Server.Endpoints.EndSession.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Model;
using Abblix.Utils;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.EndSession;

public class EndSessionHandlerTests
{
    private readonly Mock<IEndSessionRequestValidator> _validator;
    private readonly Mock<IEndSessionRequestProcessor> _processor;
    private readonly EndSessionHandler _handler;

    public EndSessionHandlerTests()
    {
        _validator = new Mock<IEndSessionRequestValidator>(MockBehavior.Strict);
        _processor = new Mock<IEndSessionRequestProcessor>(MockBehavior.Strict);
        _handler = new EndSessionHandler(_validator.Object, _processor.Object);
    }

    private static EndSessionRequest CreateEndSessionRequest() => new()
    {
        IdTokenHint = "id_token_hint_value",
        PostLogoutRedirectUri = new Uri("https://client.example.com/logout"),
        State = "state_123",
    };

    private static ValidEndSessionRequest CreateValidEndSessionRequest(EndSessionRequest request)
    {
        var clientInfo = new ClientInfo(TestConstants.DefaultClientId);
        return new ValidEndSessionRequest(request, clientInfo);
    }

    private static EndSessionSuccess CreateEndSessionSuccess()
    {
        var postLogoutRedirectUri = new Uri("https://client.example.com/logout");
        var frontChannelLogoutUris = new List<Uri>
        {
            new Uri("https://app1.example.com/logout"),
            new Uri("https://app2.example.com/logout"),
        };
        return new EndSessionSuccess(postLogoutRedirectUri, frontChannelLogoutUris);
    }

    [Fact]
    public async Task HandleAsync_SuccessfulFlow_ShouldReturnEndSessionSuccess()
    {
        var endSessionRequest = CreateEndSessionRequest();
        var validRequest = CreateValidEndSessionRequest(endSessionRequest);
        var endSessionSuccess = CreateEndSessionSuccess();

        _validator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, endSessionRequest))
            .ReturnsAsync((Result<ValidEndSessionRequest, OidcError>)(validRequest));

        _processor
            .Setup(p => p.ProcessAsync(TestTenant.Matched, validRequest))
            .ReturnsAsync((Result<IEndSessionResponse, OidcError>)(endSessionSuccess));

        var result = await _handler.HandleAsync(SingleIssuer.Tenant, endSessionRequest);

        Assert.True(result.TryGetSuccess(out var response));
        Assert.Same(endSessionSuccess, response);
        _validator.Verify(v => v.ValidateAsync(TestTenant.Matched, endSessionRequest), Times.Once);
        _processor.Verify(p => p.ProcessAsync(TestTenant.Matched, validRequest), Times.Once);
    }

    [Fact]
    public async Task HandleAsync_ValidationError_ShouldReturnError()
    {
        var endSessionRequest = CreateEndSessionRequest();
        var error = new OidcError(
            ErrorCodes.InvalidRequest,
            "Invalid id_token_hint");

        _validator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, endSessionRequest))
            .ReturnsAsync((Result<ValidEndSessionRequest, OidcError>)(error));

        var result = await _handler.HandleAsync(SingleIssuer.Tenant, endSessionRequest);

        Assert.True(result.TryGetFailure(out var failure));
        Assert.Equal(error, failure);
        _validator.Verify(v => v.ValidateAsync(TestTenant.Matched, endSessionRequest), Times.Once);
        _processor.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task HandleAsync_ProcessingError_ShouldReturnError()
    {
        var endSessionRequest = CreateEndSessionRequest();
        var validRequest = CreateValidEndSessionRequest(endSessionRequest);
        var error = new OidcError(
            ErrorCodes.ServerError,
            "Failed to end session");

        _validator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, endSessionRequest))
            .ReturnsAsync((Result<ValidEndSessionRequest, OidcError>)(validRequest));

        _processor
            .Setup(p => p.ProcessAsync(TestTenant.Matched, validRequest))
            .ReturnsAsync((Result<IEndSessionResponse, OidcError>)(error));

        var result = await _handler.HandleAsync(SingleIssuer.Tenant, endSessionRequest);

        Assert.True(result.TryGetFailure(out var failure));
        Assert.Equal(error, failure);
        _validator.Verify(v => v.ValidateAsync(TestTenant.Matched, endSessionRequest), Times.Once);
        _processor.Verify(p => p.ProcessAsync(TestTenant.Matched, validRequest), Times.Once);
    }

    [Fact]
    public async Task HandleAsync_ShouldPassValidatedRequestToProcessor()
    {
        var endSessionRequest = CreateEndSessionRequest();
        var validRequest = CreateValidEndSessionRequest(endSessionRequest);
        var endSessionSuccess = CreateEndSessionSuccess();

        _validator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, endSessionRequest))
            .ReturnsAsync((Result<ValidEndSessionRequest, OidcError>)(validRequest));

        _processor
            .Setup(p => p.ProcessAsync(TestTenant.Matched, It.Is<ValidEndSessionRequest>(r => r == validRequest)))
            .ReturnsAsync((Result<IEndSessionResponse, OidcError>)(endSessionSuccess));

        await _handler.HandleAsync(SingleIssuer.Tenant, endSessionRequest);

        _processor.Verify(p => p.ProcessAsync(TestTenant.Matched, validRequest), Times.Once);
    }

    [Fact]
    public async Task HandleAsync_ShouldCallValidatorBeforeProcessor()
    {
        var endSessionRequest = CreateEndSessionRequest();
        var validRequest = CreateValidEndSessionRequest(endSessionRequest);
        var endSessionSuccess = CreateEndSessionSuccess();

        var callOrder = new List<string>();

        _validator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, endSessionRequest))
            .ReturnsAsync(() =>
            {
                callOrder.Add("validate");
                return (Result<ValidEndSessionRequest, OidcError>)(validRequest);
            });

        _processor
            .Setup(p => p.ProcessAsync(TestTenant.Matched, validRequest))
            .ReturnsAsync(() =>
            {
                callOrder.Add("process");
                return (Result<IEndSessionResponse, OidcError>)(endSessionSuccess);
            });

        await _handler.HandleAsync(SingleIssuer.Tenant, endSessionRequest);

        Assert.Equal(2, callOrder.Count);
        Assert.Equal("validate", callOrder[0]);
        Assert.Equal("process", callOrder[1]);
    }

    [Fact]
    public async Task HandleAsync_OnError_ShouldIncludeErrorCode()
    {
        var endSessionRequest = CreateEndSessionRequest();
        var error = new OidcError(
            ErrorCodes.InvalidRequest,
            "Invalid request");

        _validator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, endSessionRequest))
            .ReturnsAsync((Result<ValidEndSessionRequest, OidcError>)(error));

        var result = await _handler.HandleAsync(SingleIssuer.Tenant, endSessionRequest);

        Assert.True(result.TryGetFailure(out var failure));
        Assert.NotNull(failure.Error);
        Assert.NotEmpty(failure.Error);
        Assert.Equal(ErrorCodes.InvalidRequest, failure.Error);
    }

    [Fact]
    public async Task HandleAsync_ShouldCallValidatorWithRequest()
    {
        var endSessionRequest = CreateEndSessionRequest();
        var error = new OidcError(ErrorCodes.InvalidRequest, "Invalid request");

        _validator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, endSessionRequest))
            .ReturnsAsync((Result<ValidEndSessionRequest, OidcError>)(error));

        await _handler.HandleAsync(SingleIssuer.Tenant, endSessionRequest);

        _validator.Verify(
            v => v.ValidateAsync(TestTenant.Matched, It.Is<EndSessionRequest>(r => r == endSessionRequest)),
            Times.Once);
    }

    [Fact]
    public async Task HandleAsync_WhenValidationFails_ShouldNotCallProcessor()
    {
        var endSessionRequest = CreateEndSessionRequest();
        var error = new OidcError(ErrorCodes.InvalidRequest, "Validation failed");

        _validator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, endSessionRequest))
            .ReturnsAsync((Result<ValidEndSessionRequest, OidcError>)(error));

        await _handler.HandleAsync(SingleIssuer.Tenant, endSessionRequest);

        _processor.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task HandleAsync_OnSuccess_ShouldReturnPostLogoutRedirectUri()
    {
        var endSessionRequest = CreateEndSessionRequest();
        var validRequest = CreateValidEndSessionRequest(endSessionRequest);
        var endSessionSuccess = CreateEndSessionSuccess();

        _validator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, endSessionRequest))
            .ReturnsAsync((Result<ValidEndSessionRequest, OidcError>)(validRequest));

        _processor
            .Setup(p => p.ProcessAsync(TestTenant.Matched, validRequest))
            .ReturnsAsync((Result<IEndSessionResponse, OidcError>)(endSessionSuccess));

        var result = await _handler.HandleAsync(SingleIssuer.Tenant, endSessionRequest);

        Assert.True(result.TryGetSuccess(out var response));
        var success = Assert.IsType<EndSessionSuccess>(response);
        Assert.NotNull(success.PostLogoutRedirectUri);
        Assert.Equal("https://client.example.com/logout", success.PostLogoutRedirectUri.ToString());
    }

    [Fact]
    public async Task HandleAsync_OnSuccess_ShouldReturnFrontChannelLogoutUris()
    {
        var endSessionRequest = CreateEndSessionRequest();
        var validRequest = CreateValidEndSessionRequest(endSessionRequest);
        var endSessionSuccess = CreateEndSessionSuccess();

        _validator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, endSessionRequest))
            .ReturnsAsync((Result<ValidEndSessionRequest, OidcError>)(validRequest));

        _processor
            .Setup(p => p.ProcessAsync(TestTenant.Matched, validRequest))
            .ReturnsAsync((Result<IEndSessionResponse, OidcError>)(endSessionSuccess));

        var result = await _handler.HandleAsync(SingleIssuer.Tenant, endSessionRequest);

        Assert.True(result.TryGetSuccess(out var response));
        var success = Assert.IsType<EndSessionSuccess>(response);
        Assert.NotNull(success.FrontChannelLogoutRequestUris);
        Assert.Equal(2, success.FrontChannelLogoutRequestUris.Count);
    }
}
