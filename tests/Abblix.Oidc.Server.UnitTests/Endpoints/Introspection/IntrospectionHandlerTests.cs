// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Text.Json.Nodes;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Introspection;
using Abblix.Oidc.Server.Endpoints.Introspection.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Model;
using Abblix.Utils;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Introspection;

public class IntrospectionHandlerTests
{
    private readonly Mock<IIntrospectionRequestValidator> _validator;
    private readonly Mock<IIntrospectionRequestProcessor> _processor;
    private readonly IntrospectionHandler _handler;

    public IntrospectionHandlerTests()
    {
        _validator = new Mock<IIntrospectionRequestValidator>(MockBehavior.Strict);
        _processor = new Mock<IIntrospectionRequestProcessor>(MockBehavior.Strict);
        _handler = new IntrospectionHandler(_validator.Object, _processor.Object);
    }

    private static IntrospectionRequest CreateIntrospectionRequest() => new()
    {
        Token = "access_token_value",
        TokenTypeHint = TokenTypeHints.AccessToken,
    };

    private static ClientRequest CreateClientRequest() => new()
    {
        ClientId = TestConstants.DefaultClientId,
    };

    private static ValidIntrospectionRequest CreateValidIntrospectionRequest(IntrospectionRequest request)
    {
        var token = new Jwt.JsonWebToken();
        return new ValidIntrospectionRequest(request, new ClientInfo(TestConstants.DefaultClientId), token, tokenClient: null);
    }

    private static IntrospectionSuccess CreateIntrospectionSuccess(bool active)
    {
        var claims = active ? new JsonObject { ["sub"] = "user_123" } : null;
        return new IntrospectionSuccess(active, claims, new ClientInfo(TestConstants.DefaultClientId));
    }

    [Fact]
    public async Task HandleAsync_SuccessfulFlow_ShouldReturnIntrospectionSuccess()
    {
        var introspectionRequest = CreateIntrospectionRequest();
        var clientRequest = CreateClientRequest();
        var validRequest = CreateValidIntrospectionRequest(introspectionRequest);
        var introspectionSuccess = CreateIntrospectionSuccess(true);

        _validator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, introspectionRequest, clientRequest))
            .ReturnsAsync((Result<ValidIntrospectionRequest, OidcError>)(validRequest));

        _processor
            .Setup(p => p.ProcessAsync(TestTenant.Matched, validRequest))
            .ReturnsAsync((Result<IntrospectionSuccess, OidcError>)(introspectionSuccess));

        var result = await _handler.HandleAsync(SingleIssuer.Tenant, introspectionRequest, clientRequest);

        Assert.True(result.TryGetSuccess(out var success));
        Assert.Same(introspectionSuccess, success);
        _validator.Verify(v => v.ValidateAsync(TestTenant.Matched, introspectionRequest, clientRequest), Times.Once);
        _processor.Verify(p => p.ProcessAsync(TestTenant.Matched, validRequest), Times.Once);
    }

    [Fact]
    public async Task HandleAsync_ValidationError_ShouldReturnError()
    {
        var introspectionRequest = CreateIntrospectionRequest();
        var clientRequest = CreateClientRequest();
        var error = new OidcError(
            ErrorCodes.InvalidClient,
            "Client authentication failed");

        _validator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, introspectionRequest, clientRequest))
            .ReturnsAsync((Result<ValidIntrospectionRequest, OidcError>)(error));

        var result = await _handler.HandleAsync(SingleIssuer.Tenant, introspectionRequest, clientRequest);

        Assert.True(result.TryGetFailure(out var failure));
        Assert.Equal(error, failure);
        _validator.Verify(v => v.ValidateAsync(TestTenant.Matched, introspectionRequest, clientRequest), Times.Once);
        _processor.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task HandleAsync_ProcessingError_ShouldReturnError()
    {
        var introspectionRequest = CreateIntrospectionRequest();
        var clientRequest = CreateClientRequest();
        var validRequest = CreateValidIntrospectionRequest(introspectionRequest);
        var error = new OidcError(
            ErrorCodes.ServerError,
            "Failed to introspect token");

        _validator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, introspectionRequest, clientRequest))
            .ReturnsAsync((Result<ValidIntrospectionRequest, OidcError>)(validRequest));

        _processor
            .Setup(p => p.ProcessAsync(TestTenant.Matched, validRequest))
            .ReturnsAsync((Result<IntrospectionSuccess, OidcError>)(error));

        var result = await _handler.HandleAsync(SingleIssuer.Tenant, introspectionRequest, clientRequest);

        Assert.True(result.TryGetFailure(out var failure));
        Assert.Equal(error, failure);
        _validator.Verify(v => v.ValidateAsync(TestTenant.Matched, introspectionRequest, clientRequest), Times.Once);
        _processor.Verify(p => p.ProcessAsync(TestTenant.Matched, validRequest), Times.Once);
    }

    [Fact]
    public async Task HandleAsync_ShouldPassValidatedRequestToProcessor()
    {
        var introspectionRequest = CreateIntrospectionRequest();
        var clientRequest = CreateClientRequest();
        var validRequest = CreateValidIntrospectionRequest(introspectionRequest);
        var introspectionSuccess = CreateIntrospectionSuccess(true);

        _validator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, introspectionRequest, clientRequest))
            .ReturnsAsync((Result<ValidIntrospectionRequest, OidcError>)(validRequest));

        _processor
            .Setup(p => p.ProcessAsync(TestTenant.Matched, It.Is<ValidIntrospectionRequest>(r => r == validRequest)))
            .ReturnsAsync((Result<IntrospectionSuccess, OidcError>)(introspectionSuccess));

        await _handler.HandleAsync(SingleIssuer.Tenant, introspectionRequest, clientRequest);

        _processor.Verify(p => p.ProcessAsync(TestTenant.Matched, validRequest), Times.Once);
    }

    [Fact]
    public async Task HandleAsync_ShouldCallValidatorBeforeProcessor()
    {
        var introspectionRequest = CreateIntrospectionRequest();
        var clientRequest = CreateClientRequest();
        var validRequest = CreateValidIntrospectionRequest(introspectionRequest);
        var introspectionSuccess = CreateIntrospectionSuccess(true);

        var callOrder = new System.Collections.Generic.List<string>();

        _validator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, introspectionRequest, clientRequest))
            .ReturnsAsync(() =>
            {
                callOrder.Add("validate");
                return (Result<ValidIntrospectionRequest, OidcError>)(validRequest);
            });

        _processor
            .Setup(p => p.ProcessAsync(TestTenant.Matched, validRequest))
            .ReturnsAsync(() =>
            {
                callOrder.Add("process");
                return (Result<IntrospectionSuccess, OidcError>)(introspectionSuccess);
            });

        await _handler.HandleAsync(SingleIssuer.Tenant, introspectionRequest, clientRequest);

        Assert.Equal(2, callOrder.Count);
        Assert.Equal("validate", callOrder[0]);
        Assert.Equal("process", callOrder[1]);
    }

    [Fact]
    public async Task HandleAsync_OnError_ShouldIncludeErrorCode()
    {
        var introspectionRequest = CreateIntrospectionRequest();
        var clientRequest = CreateClientRequest();
        var error = new OidcError(
            ErrorCodes.InvalidGrant,
            "Token is invalid");

        _validator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, introspectionRequest, clientRequest))
            .ReturnsAsync((Result<ValidIntrospectionRequest, OidcError>)(error));

        var result = await _handler.HandleAsync(SingleIssuer.Tenant, introspectionRequest, clientRequest);

        Assert.True(result.TryGetFailure(out var failure));
        Assert.NotNull(failure.Error);
        Assert.NotEmpty(failure.Error);
        Assert.Equal(ErrorCodes.InvalidGrant, failure.Error);
    }

    [Fact]
    public async Task HandleAsync_ShouldCallValidatorWithBothRequests()
    {
        var introspectionRequest = CreateIntrospectionRequest();
        var clientRequest = CreateClientRequest();
        var error = new OidcError(ErrorCodes.InvalidRequest, "Invalid request");

        _validator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, introspectionRequest, clientRequest))
            .ReturnsAsync((Result<ValidIntrospectionRequest, OidcError>)(error));

        await _handler.HandleAsync(SingleIssuer.Tenant, introspectionRequest, clientRequest);

        _validator.Verify(
            v => v.ValidateAsync(
                TestTenant.Matched,
                It.Is<IntrospectionRequest>(r => r == introspectionRequest),
                It.Is<ClientRequest>(r => r == clientRequest)),
            Times.Once);
    }

    [Fact]
    public async Task HandleAsync_WhenValidationFails_ShouldNotCallProcessor()
    {
        var introspectionRequest = CreateIntrospectionRequest();
        var clientRequest = CreateClientRequest();
        var error = new OidcError(ErrorCodes.InvalidClient, "Client not authorized");

        _validator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, introspectionRequest, clientRequest))
            .ReturnsAsync((Result<ValidIntrospectionRequest, OidcError>)(error));

        await _handler.HandleAsync(SingleIssuer.Tenant, introspectionRequest, clientRequest);

        _processor.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task HandleAsync_ShouldReturnActiveStatus()
    {
        var introspectionRequest = CreateIntrospectionRequest();
        var clientRequest = CreateClientRequest();
        var validRequest = CreateValidIntrospectionRequest(introspectionRequest);
        var introspectionSuccess = CreateIntrospectionSuccess(true);

        _validator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, introspectionRequest, clientRequest))
            .ReturnsAsync((Result<ValidIntrospectionRequest, OidcError>)(validRequest));

        _processor
            .Setup(p => p.ProcessAsync(TestTenant.Matched, validRequest))
            .ReturnsAsync((Result<IntrospectionSuccess, OidcError>)(introspectionSuccess));

        var result = await _handler.HandleAsync(SingleIssuer.Tenant, introspectionRequest, clientRequest);

        Assert.True(result.TryGetSuccess(out var success));
        Assert.True(success.Active);
    }

    // RFC 7662 section 2.2: an inactive token is reported as active false
    [Fact]
    public async Task HandleAsync_WithInactiveToken_ShouldReturnInactiveStatus()
    {
        var introspectionRequest = CreateIntrospectionRequest();
        var clientRequest = CreateClientRequest();
        var validRequest = CreateValidIntrospectionRequest(introspectionRequest);
        var introspectionSuccess = CreateIntrospectionSuccess(false);

        _validator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, introspectionRequest, clientRequest))
            .ReturnsAsync((Result<ValidIntrospectionRequest, OidcError>)(validRequest));

        _processor
            .Setup(p => p.ProcessAsync(TestTenant.Matched, validRequest))
            .ReturnsAsync((Result<IntrospectionSuccess, OidcError>)(introspectionSuccess));

        var result = await _handler.HandleAsync(SingleIssuer.Tenant, introspectionRequest, clientRequest);

        Assert.True(result.TryGetSuccess(out var success));
        Assert.False(success.Active);
        Assert.Null(success.Claims);
    }
}
