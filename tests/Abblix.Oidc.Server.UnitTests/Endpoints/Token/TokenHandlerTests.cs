// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Threading;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Token;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Tokens;
using Abblix.Oidc.Server.Model;
using Abblix.Utils;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Token;

public class TokenHandlerTests
{
    private readonly Mock<ITokenRequestValidator> _validator;
    private readonly Mock<ITokenRequestProcessor> _processor;
    private readonly TokenHandler _handler;

    public TokenHandlerTests()
    {
        _validator = new Mock<ITokenRequestValidator>(MockBehavior.Strict);
        _processor = new Mock<ITokenRequestProcessor>(MockBehavior.Strict);
        _handler = new TokenHandler(_validator.Object, _processor.Object);
    }

    private static TokenRequest CreateTokenRequest() => new()
    {
        GrantType = GrantTypes.AuthorizationCode,
        Code = "auth_code_123",
        RedirectUri = new Uri("https://client.example.com/callback"),
    };

    private static ClientRequest CreateClientRequest() => new()
    {
        ClientId = TestConstants.DefaultClientId,
    };

    private static ValidTokenRequest CreateValidTokenRequest(TokenRequest tokenRequest) => new(
        tokenRequest,
        new AuthorizedGrant(
            new Abblix.Oidc.Server.Features.UserAuthentication.AuthSession(
                "user_123",
                "session_123",
                TimeProvider.System.GetUtcNow(),
                "local"),
            new AuthorizationContext(
                TestConstants.DefaultClientId,
                [],
                null)),
        new ClientInfo(TestConstants.DefaultClientId),
        [],
        []);

    private static TokenIssued CreateTokenIssued()
    {
        var jwt = new Jwt.JsonWebToken();
        return new TokenIssued(
            new EncodedJsonWebToken(jwt, "access_token_jwt"),
            TokenTypes.Bearer,
            TimeSpan.FromHours(1),
            new Uri(TokenExchangeTokenTypes.AccessToken));
    }

    [Fact]
    public async Task HandleAsync_SuccessfulFlow_ShouldReturnTokenIssued()
    {
        var tokenRequest = CreateTokenRequest();
        var clientRequest = CreateClientRequest();
        var validRequest = CreateValidTokenRequest(tokenRequest);
        var tokenIssued = CreateTokenIssued();

        _validator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, tokenRequest, clientRequest, It.IsAny<CancellationToken>()))
            .ReturnsAsync((Result<ValidTokenRequest, OidcError>)(validRequest));

        _processor
            .Setup(p => p.ProcessAsync(TestTenant.Matched, validRequest))
            .ReturnsAsync((Result<TokenIssued, OidcError>)(tokenIssued));

        var result = await _handler.HandleAsync(SingleIssuer.Tenant, tokenRequest, clientRequest, TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var issued));
        Assert.Same(tokenIssued, issued);
        _validator.Verify(v => v.ValidateAsync(TestTenant.Matched, tokenRequest, clientRequest, It.IsAny<CancellationToken>()), Times.Once);
        _processor.Verify(p => p.ProcessAsync(TestTenant.Matched, validRequest), Times.Once);
    }

    [Fact]
    public async Task HandleAsync_ValidationError_ShouldReturnError()
    {
        var tokenRequest = CreateTokenRequest();
        var clientRequest = CreateClientRequest();
        var error = new OidcError(
            ErrorCodes.InvalidGrant,
            "Authorization code is invalid or expired");

        _validator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, tokenRequest, clientRequest, It.IsAny<CancellationToken>()))
            .ReturnsAsync((Result<ValidTokenRequest, OidcError>)(error));

        var result = await _handler.HandleAsync(SingleIssuer.Tenant, tokenRequest, clientRequest, TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var failure));
        Assert.Equal(error, failure);
        _validator.Verify(v => v.ValidateAsync(TestTenant.Matched, tokenRequest, clientRequest, It.IsAny<CancellationToken>()), Times.Once);
        _processor.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task HandleAsync_ProcessingError_ShouldReturnError()
    {
        var tokenRequest = CreateTokenRequest();
        var clientRequest = CreateClientRequest();
        var validRequest = CreateValidTokenRequest(tokenRequest);
        var error = new OidcError(
            ErrorCodes.ServerError,
            "Failed to issue token");

        _validator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, tokenRequest, clientRequest, It.IsAny<CancellationToken>()))
            .ReturnsAsync((Result<ValidTokenRequest, OidcError>)(validRequest));

        _processor
            .Setup(p => p.ProcessAsync(TestTenant.Matched, validRequest))
            .ReturnsAsync((Result<TokenIssued, OidcError>)(error));

        var result = await _handler.HandleAsync(SingleIssuer.Tenant, tokenRequest, clientRequest, TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var failure));
        Assert.Equal(error, failure);
        _validator.Verify(v => v.ValidateAsync(TestTenant.Matched, tokenRequest, clientRequest, It.IsAny<CancellationToken>()), Times.Once);
        _processor.Verify(p => p.ProcessAsync(TestTenant.Matched, validRequest), Times.Once);
    }

    [Fact]
    public async Task HandleAsync_ShouldPassValidatedRequestToProcessor()
    {
        var tokenRequest = CreateTokenRequest();
        var clientRequest = CreateClientRequest();
        var validRequest = CreateValidTokenRequest(tokenRequest);
        var tokenIssued = CreateTokenIssued();

        _validator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, tokenRequest, clientRequest, It.IsAny<CancellationToken>()))
            .ReturnsAsync((Result<ValidTokenRequest, OidcError>)(validRequest));

        _processor
            .Setup(p => p.ProcessAsync(TestTenant.Matched, It.Is<ValidTokenRequest>(r => r == validRequest)))
            .ReturnsAsync((Result<TokenIssued, OidcError>)(tokenIssued));

        await _handler.HandleAsync(SingleIssuer.Tenant, tokenRequest, clientRequest, TestContext.Current.CancellationToken);

        _processor.Verify(p => p.ProcessAsync(TestTenant.Matched, validRequest), Times.Once);
    }

    [Fact]
    public async Task HandleAsync_ShouldCallValidatorBeforeProcessor()
    {
        var tokenRequest = CreateTokenRequest();
        var clientRequest = CreateClientRequest();
        var validRequest = CreateValidTokenRequest(tokenRequest);
        var tokenIssued = CreateTokenIssued();

        var callOrder = new System.Collections.Generic.List<string>();

        _validator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, tokenRequest, clientRequest, It.IsAny<CancellationToken>()))
            .ReturnsAsync(() =>
            {
                callOrder.Add("validate");
                return (Result<ValidTokenRequest, OidcError>)(validRequest);
            });

        _processor
            .Setup(p => p.ProcessAsync(TestTenant.Matched, validRequest))
            .ReturnsAsync(() =>
            {
                callOrder.Add("process");
                return (Result<TokenIssued, OidcError>)(tokenIssued);
            });

        await _handler.HandleAsync(SingleIssuer.Tenant, tokenRequest, clientRequest, TestContext.Current.CancellationToken);

        Assert.Equal(2, callOrder.Count);
        Assert.Equal("validate", callOrder[0]);
        Assert.Equal("process", callOrder[1]);
    }

    [Fact]
    public async Task HandleAsync_OnError_ShouldIncludeErrorCode()
    {
        var tokenRequest = CreateTokenRequest();
        var clientRequest = CreateClientRequest();
        var error = new OidcError(
            ErrorCodes.InvalidClient,
            "Client authentication failed");

        _validator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, tokenRequest, clientRequest, It.IsAny<CancellationToken>()))
            .ReturnsAsync((Result<ValidTokenRequest, OidcError>)(error));

        var result = await _handler.HandleAsync(SingleIssuer.Tenant, tokenRequest, clientRequest, TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var failure));
        Assert.NotNull(failure.Error);
        Assert.NotEmpty(failure.Error);
        Assert.Equal(ErrorCodes.InvalidClient, failure.Error);
    }

    [Fact]
    public async Task HandleAsync_ShouldCallValidatorWithBothRequests()
    {
        var tokenRequest = CreateTokenRequest();
        var clientRequest = CreateClientRequest();
        var error = new OidcError(ErrorCodes.InvalidRequest, "Invalid request");

        _validator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, tokenRequest, clientRequest, It.IsAny<CancellationToken>()))
            .ReturnsAsync((Result<ValidTokenRequest, OidcError>)(error));

        await _handler.HandleAsync(SingleIssuer.Tenant, tokenRequest, clientRequest, TestContext.Current.CancellationToken);

        _validator.Verify(
            v => v.ValidateAsync(
                TestTenant.Matched,
                It.Is<TokenRequest>(r => r == tokenRequest),
                It.Is<ClientRequest>(r => r == clientRequest),
                It.IsAny<CancellationToken>()),
            Times.Once);
    }

    [Fact]
    public async Task HandleAsync_WhenValidationFails_ShouldNotCallProcessor()
    {
        var tokenRequest = CreateTokenRequest();
        var clientRequest = CreateClientRequest();
        var error = new OidcError(ErrorCodes.InvalidGrant, "Invalid authorization code");

        _validator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, tokenRequest, clientRequest, It.IsAny<CancellationToken>()))
            .ReturnsAsync((Result<ValidTokenRequest, OidcError>)(error));

        await _handler.HandleAsync(SingleIssuer.Tenant, tokenRequest, clientRequest, TestContext.Current.CancellationToken);

        _processor.VerifyNoOtherCalls();
    }
}
