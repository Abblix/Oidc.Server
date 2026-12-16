// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Revocation;
using Abblix.Oidc.Server.Endpoints.Revocation.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Model;
using Abblix.Utils;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Revocation;

public class RevocationHandlerTests
{
    private readonly Mock<IRevocationRequestValidator> _validator;
    private readonly Mock<IRevocationRequestProcessor> _processor;
    private readonly RevocationHandler _handler;

    public RevocationHandlerTests()
    {
        _validator = new Mock<IRevocationRequestValidator>(MockBehavior.Strict);
        _processor = new Mock<IRevocationRequestProcessor>(MockBehavior.Strict);
        _handler = new RevocationHandler(_validator.Object, _processor.Object);
    }

    private static RevocationRequest CreateRevocationRequest() => new()
    {
        Token = "token_to_revoke",
        TokenTypeHint = TokenTypeHints.AccessToken,
    };

    private static ClientRequest CreateClientRequest() => new()
    {
        ClientId = TestConstants.DefaultClientId,
    };

    private static ValidRevocationRequest CreateValidRevocationRequest(RevocationRequest request)
    {
        var token = new Jwt.JsonWebToken();
        return new ValidRevocationRequest(request, token, new ClientInfo(TestConstants.DefaultClientId));
    }

    private static TokenRevoked CreateTokenRevoked() => new(
        "token_id_123",
        TokenTypeHints.AccessToken,
        TimeProvider.System.GetUtcNow());

    [Fact]
    public async Task HandleAsync_SuccessfulFlow_ShouldReturnTokenRevoked()
    {
        var revocationRequest = CreateRevocationRequest();
        var clientRequest = CreateClientRequest();
        var validRequest = CreateValidRevocationRequest(revocationRequest);
        var tokenRevoked = CreateTokenRevoked();

        _validator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, revocationRequest, clientRequest))
            .ReturnsAsync((Result<ValidRevocationRequest, OidcError>)(validRequest));

        _processor
            .Setup(p => p.ProcessAsync(TestTenant.Matched, validRequest))
            .ReturnsAsync((Result<TokenRevoked, OidcError>)(tokenRevoked));

        var result = await _handler.HandleAsync(SingleIssuer.Tenant, revocationRequest, clientRequest);

        Assert.True(result.TryGetSuccess(out var revoked));
        Assert.Same(tokenRevoked, revoked);
        _validator.Verify(v => v.ValidateAsync(TestTenant.Matched, revocationRequest, clientRequest), Times.Once);
        _processor.Verify(p => p.ProcessAsync(TestTenant.Matched, validRequest), Times.Once);
    }

    [Fact]
    public async Task HandleAsync_ValidationError_ShouldReturnError()
    {
        var revocationRequest = CreateRevocationRequest();
        var clientRequest = CreateClientRequest();
        var error = new OidcError(
            ErrorCodes.InvalidClient,
            "Client authentication failed");

        _validator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, revocationRequest, clientRequest))
            .ReturnsAsync((Result<ValidRevocationRequest, OidcError>)(error));

        var result = await _handler.HandleAsync(SingleIssuer.Tenant, revocationRequest, clientRequest);

        Assert.True(result.TryGetFailure(out var failure));
        Assert.Equal(error, failure);
        _validator.Verify(v => v.ValidateAsync(TestTenant.Matched, revocationRequest, clientRequest), Times.Once);
        _processor.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task HandleAsync_ProcessingError_ShouldReturnError()
    {
        var revocationRequest = CreateRevocationRequest();
        var clientRequest = CreateClientRequest();
        var validRequest = CreateValidRevocationRequest(revocationRequest);
        var error = new OidcError(
            ErrorCodes.ServerError,
            "Failed to revoke token");

        _validator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, revocationRequest, clientRequest))
            .ReturnsAsync((Result<ValidRevocationRequest, OidcError>)(validRequest));

        _processor
            .Setup(p => p.ProcessAsync(TestTenant.Matched, validRequest))
            .ReturnsAsync((Result<TokenRevoked, OidcError>)(error));

        var result = await _handler.HandleAsync(SingleIssuer.Tenant, revocationRequest, clientRequest);

        Assert.True(result.TryGetFailure(out var failure));
        Assert.Equal(error, failure);
        _validator.Verify(v => v.ValidateAsync(TestTenant.Matched, revocationRequest, clientRequest), Times.Once);
        _processor.Verify(p => p.ProcessAsync(TestTenant.Matched, validRequest), Times.Once);
    }

    [Fact]
    public async Task HandleAsync_ShouldPassValidatedRequestToProcessor()
    {
        var revocationRequest = CreateRevocationRequest();
        var clientRequest = CreateClientRequest();
        var validRequest = CreateValidRevocationRequest(revocationRequest);
        var tokenRevoked = CreateTokenRevoked();

        _validator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, revocationRequest, clientRequest))
            .ReturnsAsync((Result<ValidRevocationRequest, OidcError>)(validRequest));

        _processor
            .Setup(p => p.ProcessAsync(TestTenant.Matched, It.Is<ValidRevocationRequest>(r => r == validRequest)))
            .ReturnsAsync((Result<TokenRevoked, OidcError>)(tokenRevoked));

        await _handler.HandleAsync(SingleIssuer.Tenant, revocationRequest, clientRequest);

        _processor.Verify(p => p.ProcessAsync(TestTenant.Matched, validRequest), Times.Once);
    }

    [Fact]
    public async Task HandleAsync_ShouldCallValidatorBeforeProcessor()
    {
        var revocationRequest = CreateRevocationRequest();
        var clientRequest = CreateClientRequest();
        var validRequest = CreateValidRevocationRequest(revocationRequest);
        var tokenRevoked = CreateTokenRevoked();

        var callOrder = new System.Collections.Generic.List<string>();

        _validator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, revocationRequest, clientRequest))
            .ReturnsAsync(() =>
            {
                callOrder.Add("validate");
                return (Result<ValidRevocationRequest, OidcError>)(validRequest);
            });

        _processor
            .Setup(p => p.ProcessAsync(TestTenant.Matched, validRequest))
            .ReturnsAsync(() =>
            {
                callOrder.Add("process");
                return (Result<TokenRevoked, OidcError>)(tokenRevoked);
            });

        await _handler.HandleAsync(SingleIssuer.Tenant, revocationRequest, clientRequest);

        Assert.Equal(2, callOrder.Count);
        Assert.Equal("validate", callOrder[0]);
        Assert.Equal("process", callOrder[1]);
    }

    [Fact]
    public async Task HandleAsync_OnError_ShouldIncludeErrorCode()
    {
        var revocationRequest = CreateRevocationRequest();
        var clientRequest = CreateClientRequest();
        var error = new OidcError(
            ErrorCodes.InvalidGrant,
            "Token is invalid");

        _validator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, revocationRequest, clientRequest))
            .ReturnsAsync((Result<ValidRevocationRequest, OidcError>)(error));

        var result = await _handler.HandleAsync(SingleIssuer.Tenant, revocationRequest, clientRequest);

        Assert.True(result.TryGetFailure(out var failure));
        Assert.NotNull(failure.Error);
        Assert.NotEmpty(failure.Error);
        Assert.Equal(ErrorCodes.InvalidGrant, failure.Error);
    }

    [Fact]
    public async Task HandleAsync_ShouldCallValidatorWithBothRequests()
    {
        var revocationRequest = CreateRevocationRequest();
        var clientRequest = CreateClientRequest();
        var error = new OidcError(ErrorCodes.InvalidRequest, "Invalid request");

        _validator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, revocationRequest, clientRequest))
            .ReturnsAsync((Result<ValidRevocationRequest, OidcError>)(error));

        await _handler.HandleAsync(SingleIssuer.Tenant, revocationRequest, clientRequest);

        _validator.Verify(
            v => v.ValidateAsync(
                TestTenant.Matched,
                It.Is<RevocationRequest>(r => r == revocationRequest),
                It.Is<ClientRequest>(r => r == clientRequest)),
            Times.Once);
    }

    [Fact]
    public async Task HandleAsync_WhenValidationFails_ShouldNotCallProcessor()
    {
        var revocationRequest = CreateRevocationRequest();
        var clientRequest = CreateClientRequest();
        var error = new OidcError(ErrorCodes.InvalidClient, "Client not authorized");

        _validator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, revocationRequest, clientRequest))
            .ReturnsAsync((Result<ValidRevocationRequest, OidcError>)(error));

        await _handler.HandleAsync(SingleIssuer.Tenant, revocationRequest, clientRequest);

        _processor.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task HandleAsync_OnSuccess_ShouldReturnTokenId()
    {
        var revocationRequest = CreateRevocationRequest();
        var clientRequest = CreateClientRequest();
        var validRequest = CreateValidRevocationRequest(revocationRequest);
        var tokenRevoked = CreateTokenRevoked();

        _validator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, revocationRequest, clientRequest))
            .ReturnsAsync((Result<ValidRevocationRequest, OidcError>)(validRequest));

        _processor
            .Setup(p => p.ProcessAsync(TestTenant.Matched, validRequest))
            .ReturnsAsync((Result<TokenRevoked, OidcError>)(tokenRevoked));

        var result = await _handler.HandleAsync(SingleIssuer.Tenant, revocationRequest, clientRequest);

        Assert.True(result.TryGetSuccess(out var revoked));
        Assert.NotNull(revoked.TokenId);
        Assert.Equal("token_id_123", revoked.TokenId);
    }

    [Fact]
    public async Task HandleAsync_OnSuccess_ShouldIncludeRevocationTimestamp()
    {
        var revocationRequest = CreateRevocationRequest();
        var clientRequest = CreateClientRequest();
        var validRequest = CreateValidRevocationRequest(revocationRequest);
        var tokenRevoked = CreateTokenRevoked();

        _validator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, revocationRequest, clientRequest))
            .ReturnsAsync((Result<ValidRevocationRequest, OidcError>)(validRequest));

        _processor
            .Setup(p => p.ProcessAsync(TestTenant.Matched, validRequest))
            .ReturnsAsync((Result<TokenRevoked, OidcError>)(tokenRevoked));

        var result = await _handler.HandleAsync(SingleIssuer.Tenant, revocationRequest, clientRequest);

        Assert.True(result.TryGetSuccess(out var revoked));
        Assert.NotEqual(default, revoked.RevokedAt);
    }
}
