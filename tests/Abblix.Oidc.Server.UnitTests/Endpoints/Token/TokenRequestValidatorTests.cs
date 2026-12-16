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
using Abblix.Oidc.Server.Endpoints.Token.Validation;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Token;

public class TokenRequestValidatorTests
{
    private readonly Mock<ITokenContextValidator> _contextValidator;
    private readonly TokenRequestValidator _validator;

    public TokenRequestValidatorTests()
    {
        _contextValidator = new Mock<ITokenContextValidator>(MockBehavior.Strict);
        _validator = new TokenRequestValidator(_contextValidator.Object);
    }

    private static TokenRequest CreateTokenRequest() => new()
    {
        GrantType = GrantTypes.AuthorizationCode,
        Code = "auth_code_123",
        RedirectUri = TestConstants.DefaultRedirectUri,
    };

    private static ClientRequest CreateClientRequest() => new()
    {
        ClientId = TestConstants.DefaultClientId,
    };

    private static AuthorizedGrant CreateAuthorizedGrant() => new(
        new Abblix.Oidc.Server.Features.UserAuthentication.AuthSession(
            "user_123",
            "session_123",
            TimeProvider.System.GetUtcNow(),
            "local"),
        new AuthorizationContext(
            TestConstants.DefaultClientId,
            [],
            null));

    [Fact]
    public async Task ValidateAsync_WhenContextValidatorSucceeds_ShouldReturnValidRequest()
    {
        var tokenRequest = CreateTokenRequest();
        var clientRequest = CreateClientRequest();

        _contextValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<TokenValidationContext>(), It.IsAny<CancellationToken>()))
            .Callback<TenantDefinition, TokenValidationContext, CancellationToken>((_, ctx, _) =>
            {
                ctx.ClientInfo = new ClientInfo(TestConstants.DefaultClientId);
                ctx.AuthorizedGrant = CreateAuthorizedGrant();
                ctx.Scope = [];
                ctx.Resources = [];
            })
            .ReturnsAsync((OidcError?)null);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, tokenRequest, clientRequest, TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var validRequest));
        Assert.NotNull(validRequest);
        Assert.Equal(tokenRequest.GrantType, validRequest.Model.GrantType);
    }

    [Fact]
    public async Task ValidateAsync_WhenContextValidatorFails_ShouldReturnError()
    {
        var tokenRequest = CreateTokenRequest();
        var clientRequest = CreateClientRequest();
        var error = new OidcError(
            ErrorCodes.InvalidGrant,
            "Authorization code is invalid or expired");

        _contextValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<TokenValidationContext>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(error);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, tokenRequest, clientRequest, TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var failure));
        Assert.Equal(error, failure);
    }

    [Fact]
    public async Task ValidateAsync_ShouldCreateContextWithBothRequests()
    {
        var tokenRequest = CreateTokenRequest();
        var clientRequest = CreateClientRequest();
        TokenValidationContext? capturedContext = null;

        _contextValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<TokenValidationContext>(), It.IsAny<CancellationToken>()))
            .Callback<TenantDefinition, TokenValidationContext, CancellationToken>((_, ctx, _) =>
            {
                capturedContext = ctx;
                ctx.ClientInfo = new ClientInfo(TestConstants.DefaultClientId);
                ctx.AuthorizedGrant = CreateAuthorizedGrant();
                ctx.Scope = [];
                ctx.Resources = [];
            })
            .ReturnsAsync((OidcError?)null);

        await _validator.ValidateAsync(SingleIssuer.Tenant, tokenRequest, clientRequest, TestContext.Current.CancellationToken);

        Assert.NotNull(capturedContext);
        Assert.Same(tokenRequest, capturedContext.Request);
        Assert.Same(clientRequest, capturedContext.ClientRequest);
    }

    [Fact]
    public async Task ValidateAsync_ShouldCallContextValidatorOnce()
    {
        var tokenRequest = CreateTokenRequest();
        var clientRequest = CreateClientRequest();

        _contextValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<TokenValidationContext>(), It.IsAny<CancellationToken>()))
            .Callback<TenantDefinition, TokenValidationContext, CancellationToken>((_, ctx, _) =>
            {
                ctx.ClientInfo = new ClientInfo(TestConstants.DefaultClientId);
                ctx.AuthorizedGrant = CreateAuthorizedGrant();
                ctx.Scope = [];
                ctx.Resources = [];
            })
            .ReturnsAsync((OidcError?)null);

        await _validator.ValidateAsync(SingleIssuer.Tenant, tokenRequest, clientRequest, TestContext.Current.CancellationToken);

        _contextValidator.Verify(
            v => v.ValidateAsync(TestTenant.Matched, It.IsAny<TokenValidationContext>(), It.IsAny<CancellationToken>()),
            Times.Once);
    }

    [Fact]
    public async Task ValidateAsync_OnSuccess_ShouldWrapContextInValidRequest()
    {
        var tokenRequest = CreateTokenRequest();
        var clientRequest = CreateClientRequest();
        TokenValidationContext? capturedContext = null;

        _contextValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<TokenValidationContext>(), It.IsAny<CancellationToken>()))
            .Callback<TenantDefinition, TokenValidationContext, CancellationToken>((_, ctx, _) =>
            {
                capturedContext = ctx;
                ctx.ClientInfo = new ClientInfo(TestConstants.DefaultClientId);
                ctx.AuthorizedGrant = CreateAuthorizedGrant();
                ctx.Scope = [];
                ctx.Resources = [];
            })
            .ReturnsAsync((OidcError?)null);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, tokenRequest, clientRequest, TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var validRequest));
        Assert.NotNull(capturedContext);
        Assert.Same(capturedContext.Request, validRequest.Model);
        Assert.Same(capturedContext.ClientInfo, validRequest.ClientInfo);
        Assert.Same(capturedContext.AuthorizedGrant, validRequest.AuthorizedGrant);
    }

    [Fact]
    public async Task ValidateAsync_WhenValidatorReturnsNull_ShouldSucceed()
    {
        var tokenRequest = CreateTokenRequest();
        var clientRequest = CreateClientRequest();

        _contextValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<TokenValidationContext>(), It.IsAny<CancellationToken>()))
            .Callback<TenantDefinition, TokenValidationContext, CancellationToken>((_, ctx, _) =>
            {
                ctx.ClientInfo = new ClientInfo(TestConstants.DefaultClientId);
                ctx.AuthorizedGrant = CreateAuthorizedGrant();
                ctx.Scope = [];
                ctx.Resources = [];
            })
            .ReturnsAsync((OidcError?)null);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, tokenRequest, clientRequest, TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var validRequest));
        Assert.NotNull(validRequest);
    }

    [Fact]
    public async Task ValidateAsync_OnError_ShouldPreserveErrorDetails()
    {
        var tokenRequest = CreateTokenRequest();
        var clientRequest = CreateClientRequest();
        var error = new OidcError(
            ErrorCodes.InvalidClient,
            "Client authentication failed");

        _contextValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<TokenValidationContext>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(error);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, tokenRequest, clientRequest, TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var failure));
        Assert.Equal(ErrorCodes.InvalidClient, failure.Error);
        Assert.Equal("Client authentication failed", failure.ErrorDescription);
    }

    [Fact]
    public async Task ValidateAsync_ShouldCreateNewContextForEachRequest()
    {
        var tokenRequest1 = CreateTokenRequest();
        var tokenRequest2 = CreateTokenRequest();
        var clientRequest = CreateClientRequest();
        var capturedContexts = new System.Collections.Generic.List<TokenValidationContext>();

        _contextValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<TokenValidationContext>(), It.IsAny<CancellationToken>()))
            .Callback<TenantDefinition, TokenValidationContext, CancellationToken>((_, ctx, _) =>
            {
                capturedContexts.Add(ctx);
                ctx.ClientInfo = new ClientInfo(TestConstants.DefaultClientId);
                ctx.AuthorizedGrant = CreateAuthorizedGrant();
                ctx.Scope = [];
                ctx.Resources = [];
            })
            .ReturnsAsync((OidcError?)null);

        await _validator.ValidateAsync(SingleIssuer.Tenant, tokenRequest1, clientRequest, TestContext.Current.CancellationToken);
        await _validator.ValidateAsync(SingleIssuer.Tenant, tokenRequest2, clientRequest, TestContext.Current.CancellationToken);

        Assert.Equal(2, capturedContexts.Count);
        Assert.NotSame(capturedContexts[0], capturedContexts[1]);
    }

    [Fact]
    public async Task ValidateAsync_WithDifferentGrantTypes_ShouldValidateEach()
    {
        var authCodeRequest = new TokenRequest
        {
            GrantType = GrantTypes.AuthorizationCode,
            Code = "auth_code_123",
            RedirectUri = TestConstants.DefaultRedirectUri,
        };

        var refreshTokenRequest = new TokenRequest
        {
            GrantType = GrantTypes.RefreshToken,
            RefreshToken = "refresh_token_123",
        };

        var clientRequest = CreateClientRequest();

        _contextValidator
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<TokenValidationContext>(), It.IsAny<CancellationToken>()))
            .Callback<TenantDefinition, TokenValidationContext, CancellationToken>((_, ctx, _) =>
            {
                ctx.ClientInfo = new ClientInfo(TestConstants.DefaultClientId);
                ctx.AuthorizedGrant = CreateAuthorizedGrant();
                ctx.Scope = [];
                ctx.Resources = [];
            })
            .ReturnsAsync((OidcError?)null);

        var result1 = await _validator.ValidateAsync(SingleIssuer.Tenant, authCodeRequest, clientRequest, TestContext.Current.CancellationToken);
        var result2 = await _validator.ValidateAsync(SingleIssuer.Tenant, refreshTokenRequest, clientRequest, TestContext.Current.CancellationToken);

        Assert.True(result1.TryGetSuccess(out var validRequest1));
        Assert.True(result2.TryGetSuccess(out var validRequest2));
        Assert.Equal(GrantTypes.AuthorizationCode, validRequest1.Model.GrantType);
        Assert.Equal(GrantTypes.RefreshToken, validRequest2.Model.GrantType);
        _contextValidator.Verify(
            v => v.ValidateAsync(TestTenant.Matched, It.IsAny<TokenValidationContext>(), It.IsAny<CancellationToken>()),
            Times.Exactly(2));
    }

    [Fact]
    public async Task ValidateAsync_ShouldPassCreatedContextToValidator()
    {
        var tokenRequest = CreateTokenRequest();
        var clientRequest = CreateClientRequest();
        TokenValidationContext? capturedContext = null;

        _contextValidator
            .Setup(v => v.ValidateAsync(
                TestTenant.Matched,
                It.Is<TokenValidationContext>(
                    ctx => ctx.Request == tokenRequest && ctx.ClientRequest == clientRequest),
                It.IsAny<CancellationToken>()))
            .Callback<TenantDefinition, TokenValidationContext, CancellationToken>((_, ctx, _) =>
            {
                capturedContext = ctx;
                ctx.ClientInfo = new ClientInfo(TestConstants.DefaultClientId);
                ctx.AuthorizedGrant = CreateAuthorizedGrant();
                ctx.Scope = [];
                ctx.Resources = [];
            })
            .ReturnsAsync((OidcError?)null);

        await _validator.ValidateAsync(SingleIssuer.Tenant, tokenRequest, clientRequest, TestContext.Current.CancellationToken);

        Assert.NotNull(capturedContext);
        Assert.Same(tokenRequest, capturedContext.Request);
        Assert.Same(clientRequest, capturedContext.ClientRequest);
        _contextValidator.Verify(
            v => v.ValidateAsync(
                TestTenant.Matched,
                It.Is<TokenValidationContext>(
                    ctx => ctx.Request == tokenRequest && ctx.ClientRequest == clientRequest),
                It.IsAny<CancellationToken>()),
            Times.Once);
    }
}
