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
using Abblix.Oidc.Server.Endpoints.EndSession;
using Abblix.Oidc.Server.Endpoints.EndSession.Validation;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.EndSession;

public class EndSessionRequestValidatorTests
{
    private readonly Mock<IEndSessionContextValidator> _contextValidator;
    private readonly EndSessionRequestValidator _validator;

    public EndSessionRequestValidatorTests()
    {
        _contextValidator = new Mock<IEndSessionContextValidator>(MockBehavior.Strict);
        _validator = new EndSessionRequestValidator(_contextValidator.Object);
    }

    private static EndSessionRequest CreateEndSessionRequest(
        string? idTokenHint = "id_token_value",
        string? postLogoutRedirectUri = "https://client.example.com/logout",
        string? state = "state_123",
        string? clientId = null)
    {
        return new EndSessionRequest
        {
            IdTokenHint = idTokenHint,
            PostLogoutRedirectUri = postLogoutRedirectUri != null ? new Uri(postLogoutRedirectUri) : null,
            State = state,
            ClientId = clientId,
        };
    }

    [Fact]
    public async Task ValidateAsync_WithValidRequest_ShouldReturnValidEndSessionRequest()
    {
        var endSessionRequest = CreateEndSessionRequest(clientId: TestConstants.DefaultClientId);
        var clientInfo = new ClientInfo(TestConstants.DefaultClientId);

        _contextValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.Is<EndSessionValidationContext>(c => c.Request == endSessionRequest)))
            .Callback(new Action<TenantDefinition, EndSessionValidationContext>((_, ctx) => ctx.ClientInfo = clientInfo))
            .ReturnsAsync((OidcError?)null);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, endSessionRequest);

        Assert.True(result.TryGetSuccess(out var validRequest));
        Assert.Same(endSessionRequest, validRequest.Model);
        Assert.Same(clientInfo, validRequest.ClientInfo);
        _contextValidator.Verify(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<EndSessionValidationContext>()), Times.Once);
    }

    [Fact]
    public async Task ValidateAsync_WithValidationError_ShouldReturnError()
    {
        var endSessionRequest = CreateEndSessionRequest();
        var error = new OidcError(
            ErrorCodes.InvalidRequest,
            "Invalid id_token_hint");

        _contextValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<EndSessionValidationContext>()))
            .ReturnsAsync(error);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, endSessionRequest);

        Assert.True(result.TryGetFailure(out var actualError));
        Assert.Same(error, actualError);
        _contextValidator.Verify(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<EndSessionValidationContext>()), Times.Once);
    }

    [Fact]
    public async Task ValidateAsync_ShouldCreateContextWithRequest()
    {
        var endSessionRequest = CreateEndSessionRequest();
        EndSessionValidationContext? capturedContext = null;

        _contextValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<EndSessionValidationContext>()))
            .Callback(new Action<TenantDefinition, EndSessionValidationContext>((_, ctx) => capturedContext = ctx))
            .ReturnsAsync((OidcError?)null);

        await _validator.ValidateAsync(SingleIssuer.Tenant, endSessionRequest);

        Assert.NotNull(capturedContext);
        Assert.Same(endSessionRequest, capturedContext.Request);
        _contextValidator.Verify(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<EndSessionValidationContext>()), Times.Once);
    }

    [Fact]
    public async Task ValidateAsync_ShouldCallContextValidatorOnce()
    {
        var endSessionRequest = CreateEndSessionRequest();

        _contextValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<EndSessionValidationContext>()))
            .ReturnsAsync((OidcError?)null);

        await _validator.ValidateAsync(SingleIssuer.Tenant, endSessionRequest);

        _contextValidator.Verify(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<EndSessionValidationContext>()), Times.Once);
    }

    [Fact]
    public async Task ValidateAsync_ShouldExtractClientInfoFromContext()
    {
        var endSessionRequest = CreateEndSessionRequest();
        var expectedClientInfo = new ClientInfo("client_456");

        _contextValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<EndSessionValidationContext>()))
            .Callback(new Action<TenantDefinition, EndSessionValidationContext>((_, ctx) => ctx.ClientInfo = expectedClientInfo))
            .ReturnsAsync((OidcError?)null);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, endSessionRequest);

        Assert.True(result.TryGetSuccess(out var validRequest));
        Assert.Same(expectedClientInfo, validRequest.ClientInfo);
    }

    [Fact]
    public async Task ValidateAsync_OnError_ShouldPreserveErrorDetails()
    {
        var endSessionRequest = CreateEndSessionRequest();
        var error = new OidcError(
            ErrorCodes.InvalidClient,
            "Client not found");

        _contextValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<EndSessionValidationContext>()))
            .ReturnsAsync(error);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, endSessionRequest);

        Assert.True(result.TryGetFailure(out var actualError));
        Assert.Equal(ErrorCodes.InvalidClient, actualError.Error);
        Assert.Equal("Client not found", actualError.ErrorDescription);
    }

    [Fact]
    public async Task ValidateAsync_WithAllParameters_ShouldSucceed()
    {
        var endSessionRequest = CreateEndSessionRequest(
            idTokenHint: "token_123",
            postLogoutRedirectUri: "https://app.example.com/signout",
            state: "xyz789",
            clientId: "client_999");
        var clientInfo = new ClientInfo("client_999");

        _contextValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<EndSessionValidationContext>()))
            .Callback(new Action<TenantDefinition, EndSessionValidationContext>((_, ctx) => ctx.ClientInfo = clientInfo))
            .ReturnsAsync((OidcError?)null);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, endSessionRequest);

        Assert.True(result.TryGetSuccess(out var validRequest));
        Assert.Same(endSessionRequest, validRequest.Model);
        Assert.Equal("token_123", validRequest.Model.IdTokenHint);
        Assert.Equal("https://app.example.com/signout", validRequest.Model.PostLogoutRedirectUri?.ToString());
        Assert.Equal("xyz789", validRequest.Model.State);
        Assert.Equal("client_999", validRequest.Model.ClientId);
    }

    [Fact]
    public async Task ValidateAsync_WithMinimalParameters_ShouldSucceed()
    {
        var endSessionRequest = CreateEndSessionRequest(
            idTokenHint: null,
            postLogoutRedirectUri: null,
            state: null,
            clientId: null);

        _contextValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<EndSessionValidationContext>()))
            .ReturnsAsync((OidcError?)null);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, endSessionRequest);

        Assert.True(result.TryGetSuccess(out var validRequest));
        Assert.Same(endSessionRequest, validRequest.Model);
    }

    [Fact]
    public async Task ValidateAsync_OnSuccess_ShouldReturnCompleteValidRequest()
    {
        var endSessionRequest = CreateEndSessionRequest(clientId: TestConstants.DefaultClientId);
        var clientInfo = new ClientInfo(TestConstants.DefaultClientId);

        _contextValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<EndSessionValidationContext>()))
            .Callback(new Action<TenantDefinition, EndSessionValidationContext>((_, ctx) => ctx.ClientInfo = clientInfo))
            .ReturnsAsync((OidcError?)null);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, endSessionRequest);

        Assert.True(result.TryGetSuccess(out var validRequest));
        Assert.NotNull(validRequest.Model);
        Assert.NotNull(validRequest.ClientInfo);
        Assert.Same(endSessionRequest, validRequest.Model);
        Assert.Same(clientInfo, validRequest.ClientInfo);
    }

    [Fact]
    public async Task ValidateAsync_ShouldNotModifyRequest()
    {
        var endSessionRequest = CreateEndSessionRequest(
            idTokenHint: "original_token",
            postLogoutRedirectUri: "https://original.example.com/logout",
            state: "original_state",
            clientId: "original_client");

        _contextValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<EndSessionValidationContext>()))
            .ReturnsAsync((OidcError?)null);

        await _validator.ValidateAsync(SingleIssuer.Tenant, endSessionRequest);

        Assert.Equal("original_token", endSessionRequest.IdTokenHint);
        Assert.Equal("https://original.example.com/logout", endSessionRequest.PostLogoutRedirectUri?.ToString());
        Assert.Equal("original_state", endSessionRequest.State);
        Assert.Equal("original_client", endSessionRequest.ClientId);
    }
}
