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
using Abblix.Oidc.Server.Endpoints.Authorization;
using Abblix.Oidc.Server.Endpoints.Authorization.Interfaces;
using Abblix.Oidc.Server.Endpoints.Authorization.Validation;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Authorization;

public class AuthorizationRequestValidatorTests
{
    private readonly Mock<IAuthorizationContextValidator> _contextValidator;
    private readonly AuthorizationRequestValidator _validator;

    public AuthorizationRequestValidatorTests()
    {
        _contextValidator = new Mock<IAuthorizationContextValidator>(MockBehavior.Strict);
        _validator = new AuthorizationRequestValidator(_contextValidator.Object);
    }

    private static AuthorizationRequest CreateRequest() => new()
    {
        ClientId = TestConstants.DefaultClientId,
        ResponseType = [ResponseTypes.Code],
        RedirectUri = TestConstants.DefaultRedirectUri,
        Scope = [Scopes.OpenId],
    };

    [Fact]
    public async Task ValidateAsync_WhenContextValidatorSucceeds_ShouldReturnValidRequest()
    {
        var request = CreateRequest();
        _contextValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<AuthorizationValidationContext>()))
            .Callback<TenantDefinition, AuthorizationValidationContext>((_, ctx) =>
            {
                ctx.ClientInfo = new ClientInfo(TestConstants.DefaultClientId);
                ctx.ResponseMode = ResponseModes.Query;
            })
            .ReturnsAsync((AuthorizationRequestValidationError?)null);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, request, new Mock<IClientInfoProvider>().Object);

        Assert.True(result.TryGetSuccess(out var validRequest));
        Assert.NotNull(validRequest);
        Assert.Equal(request.ClientId, validRequest.Model.ClientId);
    }

    [Fact]
    public async Task ValidateAsync_WhenContextValidatorFails_ShouldReturnError()
    {
        var request = CreateRequest();
        var error = new AuthorizationRequestValidationError(
            ErrorCodes.InvalidScope,
            "Invalid scope",
            request.RedirectUri,
            ResponseModes.Query);

        _contextValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<AuthorizationValidationContext>()))
            .ReturnsAsync(error);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, request, new Mock<IClientInfoProvider>().Object);

        Assert.True(result.TryGetFailure(out var failure));
        Assert.Equal(error, failure);
    }

    [Fact]
    public async Task ValidateAsync_ShouldCreateContextWithRequest()
    {
        var request = CreateRequest();
        AuthorizationValidationContext? capturedContext = null;

        _contextValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<AuthorizationValidationContext>()))
            .Callback<TenantDefinition, AuthorizationValidationContext>((_, ctx) =>
            {
                capturedContext = ctx;
                ctx.ClientInfo = new ClientInfo(TestConstants.DefaultClientId);
                ctx.ResponseMode = ResponseModes.Query;
            })
            .ReturnsAsync((AuthorizationRequestValidationError?)null);

        await _validator.ValidateAsync(SingleIssuer.Tenant, request, new Mock<IClientInfoProvider>().Object);

        Assert.NotNull(capturedContext);
        Assert.Same(request, capturedContext.Request);
    }

    [Fact]
    public async Task ValidateAsync_ShouldCallContextValidatorOnce()
    {
        var request = CreateRequest();
        _contextValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<AuthorizationValidationContext>()))
            .Callback<TenantDefinition, AuthorizationValidationContext>((_, ctx) =>
            {
                ctx.ClientInfo = new ClientInfo(TestConstants.DefaultClientId);
                ctx.ResponseMode = ResponseModes.Query;
            })
            .ReturnsAsync((AuthorizationRequestValidationError?)null);

        await _validator.ValidateAsync(SingleIssuer.Tenant, request, new Mock<IClientInfoProvider>().Object);

        _contextValidator.Verify(
            v => v.ValidateAsync(TestTenant.Matched, It.IsAny<AuthorizationValidationContext>()),
            Times.Once);
    }

    [Fact]
    public async Task ValidateAsync_OnSuccess_ShouldWrapContextInValidRequest()
    {
        var request = CreateRequest();
        AuthorizationValidationContext? capturedContext = null;

        _contextValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<AuthorizationValidationContext>()))
            .Callback<TenantDefinition, AuthorizationValidationContext>((_, ctx) =>
            {
                capturedContext = ctx;
                ctx.ClientInfo = new ClientInfo(TestConstants.DefaultClientId);
                ctx.ResponseMode = ResponseModes.Query;
            })
            .ReturnsAsync((AuthorizationRequestValidationError?)null);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, request, new Mock<IClientInfoProvider>().Object);

        Assert.True(result.TryGetSuccess(out var validRequest));
        Assert.NotNull(capturedContext);
        Assert.Same(capturedContext.Request, validRequest.Model);
        Assert.Same(capturedContext.ClientInfo, validRequest.ClientInfo);
        Assert.Equal(capturedContext.ResponseMode, validRequest.ResponseMode);
    }

    [Fact]
    public async Task ValidateAsync_WhenValidatorReturnsNull_ShouldSucceed()
    {
        var request = CreateRequest();
        _contextValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<AuthorizationValidationContext>()))
            .Callback<TenantDefinition, AuthorizationValidationContext>((_, ctx) =>
            {
                ctx.ClientInfo = new ClientInfo(TestConstants.DefaultClientId);
                ctx.ResponseMode = ResponseModes.Query;
            })
            .ReturnsAsync((AuthorizationRequestValidationError?)null);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, request, new Mock<IClientInfoProvider>().Object);

        Assert.True(result.TryGetSuccess(out var validRequest));
        Assert.NotNull(validRequest);
    }

    [Fact]
    public async Task ValidateAsync_OnError_ShouldPreserveErrorDetails()
    {
        var request = CreateRequest();
        var error = new AuthorizationRequestValidationError(
            ErrorCodes.UnauthorizedClient,
            "Client not authorized for this operation",
            request.RedirectUri,
            ResponseModes.Query);

        _contextValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<AuthorizationValidationContext>()))
            .ReturnsAsync(error);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, request, new Mock<IClientInfoProvider>().Object);

        Assert.True(result.TryGetFailure(out var failure));
        Assert.Equal(ErrorCodes.UnauthorizedClient, failure.Error);
        Assert.Equal("Client not authorized for this operation", failure.ErrorDescription);
    }

    [Fact]
    public async Task ValidateAsync_ShouldCreateNewContextForEachRequest()
    {
        var request1 = CreateRequest();
        var request2 = CreateRequest();
        var capturedContexts = new System.Collections.Generic.List<AuthorizationValidationContext>();

        _contextValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<AuthorizationValidationContext>()))
            .Callback<TenantDefinition, AuthorizationValidationContext>((_, ctx) =>
            {
                capturedContexts.Add(ctx);
                ctx.ClientInfo = new ClientInfo(TestConstants.DefaultClientId);
                ctx.ResponseMode = ResponseModes.Query;
            })
            .ReturnsAsync((AuthorizationRequestValidationError?)null);

        await _validator.ValidateAsync(SingleIssuer.Tenant, request1, new Mock<IClientInfoProvider>().Object);
        await _validator.ValidateAsync(SingleIssuer.Tenant, request2, new Mock<IClientInfoProvider>().Object);

        Assert.Equal(2, capturedContexts.Count);
        Assert.NotSame(capturedContexts[0], capturedContexts[1]);
    }

    [Fact]
    public async Task ValidateAsync_WithDifferentRequests_ShouldValidateEach()
    {
        var request1 = new AuthorizationRequest
        {
            ClientId = "client_1",
            ResponseType = [ResponseTypes.Code],
            RedirectUri = TestConstants.DefaultRedirectUri,
            Scope = [Scopes.OpenId],
        };

        var request2 = new AuthorizationRequest
        {
            ClientId = "client_2",
            ResponseType = [ResponseTypes.Code, ResponseTypes.IdToken],
            RedirectUri = new Uri("https://client2.example.com/callback"),
            Scope = [Scopes.OpenId, Scopes.Profile],
        };

        _contextValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<AuthorizationValidationContext>()))
            .Callback<TenantDefinition, AuthorizationValidationContext>((_, ctx) =>
            {
                ctx.ClientInfo = new ClientInfo(ctx.Request.ClientId!);
                ctx.ResponseMode = ResponseModes.Query;
            })
            .ReturnsAsync((AuthorizationRequestValidationError?)null);

        var result1 = await _validator.ValidateAsync(SingleIssuer.Tenant, request1, new Mock<IClientInfoProvider>().Object);
        var result2 = await _validator.ValidateAsync(SingleIssuer.Tenant, request2, new Mock<IClientInfoProvider>().Object);

        Assert.True(result1.TryGetSuccess(out var validRequest1));
        Assert.True(result2.TryGetSuccess(out var validRequest2));
        Assert.Equal("client_1", validRequest1.Model.ClientId);
        Assert.Equal("client_2", validRequest2.Model.ClientId);
        _contextValidator.Verify(
            v => v.ValidateAsync(TestTenant.Matched, It.IsAny<AuthorizationValidationContext>()),
            Times.Exactly(2));
    }

    [Fact]
    public async Task ValidateAsync_ShouldPassCreatedContextToValidator()
    {
        var request = CreateRequest();
        AuthorizationValidationContext? capturedContext = null;

        _contextValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.Is<AuthorizationValidationContext>(ctx => ctx.Request == request)))
            .Callback<TenantDefinition, AuthorizationValidationContext>((_, ctx) =>
            {
                capturedContext = ctx;
                ctx.ClientInfo = new ClientInfo(TestConstants.DefaultClientId);
                ctx.ResponseMode = ResponseModes.Query;
            })
            .ReturnsAsync((AuthorizationRequestValidationError?)null);

        await _validator.ValidateAsync(SingleIssuer.Tenant, request, new Mock<IClientInfoProvider>().Object);

        Assert.NotNull(capturedContext);
        Assert.Same(request, capturedContext.Request);
        _contextValidator.Verify(
            v => v.ValidateAsync(TestTenant.Matched, It.Is<AuthorizationValidationContext>(ctx => ctx.Request == request)),
            Times.Once);
    }
}
