// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Token.Validation;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Model;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Token.Validation;

public class TokenContextValidatorCompositeTests
{
    private static TokenValidationContext CreateContext()
    {
        var tokenRequest = new TokenRequest();
        var clientRequest = new ClientRequest();
        return new TokenValidationContext(tokenRequest, clientRequest) { Clients = Mock.Of<IClientInfoProvider>() };
    }

    [Fact]
    public async Task ValidateAsync_WithNoValidators_ShouldSucceed()
    {
        var validator = new TokenContextValidatorComposite([]);
        var context = CreateContext();

        var error = await validator.ValidateAsync(SingleIssuer.Tenant, context, TestContext.Current.CancellationToken);

        Assert.Null(error);
    }

    [Fact]
    public async Task ValidateAsync_WithAllValidatorsSucceeding_ShouldSucceed()
    {
        var validator1 = new Mock<ITokenContextValidator>(MockBehavior.Strict);
        var validator2 = new Mock<ITokenContextValidator>(MockBehavior.Strict);
        var validator3 = new Mock<ITokenContextValidator>(MockBehavior.Strict);

        validator1.Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<TokenValidationContext>(), It.IsAny<CancellationToken>())).ReturnsAsync((OidcError?)null);
        validator2.Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<TokenValidationContext>(), It.IsAny<CancellationToken>())).ReturnsAsync((OidcError?)null);
        validator3.Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<TokenValidationContext>(), It.IsAny<CancellationToken>())).ReturnsAsync((OidcError?)null);

        var composite = new TokenContextValidatorComposite([
            validator1.Object,
            validator2.Object,
            validator3.Object
        ]);
        var context = CreateContext();

        var error = await composite.ValidateAsync(SingleIssuer.Tenant, context, TestContext.Current.CancellationToken);

        Assert.Null(error);
        validator1.Verify(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<TokenValidationContext>(), It.IsAny<CancellationToken>()), Times.Once);
        validator2.Verify(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<TokenValidationContext>(), It.IsAny<CancellationToken>()), Times.Once);
        validator3.Verify(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<TokenValidationContext>(), It.IsAny<CancellationToken>()), Times.Once);
    }

    [Fact]
    public async Task ValidateAsync_WhenFirstValidatorFails_ShouldReturnError()
    {
        var error1 = new OidcError(ErrorCodes.InvalidRequest, "First validator error");
        var validator1 = new Mock<ITokenContextValidator>(MockBehavior.Strict);
        var validator2 = new Mock<ITokenContextValidator>(MockBehavior.Strict);

        validator1.Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<TokenValidationContext>(), It.IsAny<CancellationToken>())).ReturnsAsync(error1);

        var composite = new TokenContextValidatorComposite([
            validator1.Object,
            validator2.Object
        ]);
        var context = CreateContext();

        var error = await composite.ValidateAsync(SingleIssuer.Tenant, context, TestContext.Current.CancellationToken);

        Assert.Same(error1, error);
        validator1.Verify(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<TokenValidationContext>(), It.IsAny<CancellationToken>()), Times.Once);
        validator2.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task ValidateAsync_WhenMiddleValidatorFails_ShouldReturnError()
    {
        var error2 = new OidcError(ErrorCodes.InvalidClient, "Second validator error");
        var validator1 = new Mock<ITokenContextValidator>(MockBehavior.Strict);
        var validator2 = new Mock<ITokenContextValidator>(MockBehavior.Strict);
        var validator3 = new Mock<ITokenContextValidator>(MockBehavior.Strict);

        validator1.Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<TokenValidationContext>(), It.IsAny<CancellationToken>())).ReturnsAsync((OidcError?)null);
        validator2.Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<TokenValidationContext>(), It.IsAny<CancellationToken>())).ReturnsAsync(error2);

        var composite = new TokenContextValidatorComposite([
            validator1.Object,
            validator2.Object,
            validator3.Object
        ]);
        var context = CreateContext();

        var error = await composite.ValidateAsync(SingleIssuer.Tenant, context, TestContext.Current.CancellationToken);

        Assert.Same(error2, error);
        validator1.Verify(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<TokenValidationContext>(), It.IsAny<CancellationToken>()), Times.Once);
        validator2.Verify(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<TokenValidationContext>(), It.IsAny<CancellationToken>()), Times.Once);
        validator3.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task ValidateAsync_WhenLastValidatorFails_ShouldReturnError()
    {
        var error3 = new OidcError(ErrorCodes.UnauthorizedClient, "Third validator error");
        var validator1 = new Mock<ITokenContextValidator>(MockBehavior.Strict);
        var validator2 = new Mock<ITokenContextValidator>(MockBehavior.Strict);
        var validator3 = new Mock<ITokenContextValidator>(MockBehavior.Strict);

        validator1.Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<TokenValidationContext>(), It.IsAny<CancellationToken>())).ReturnsAsync((OidcError?)null);
        validator2.Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<TokenValidationContext>(), It.IsAny<CancellationToken>())).ReturnsAsync((OidcError?)null);
        validator3.Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<TokenValidationContext>(), It.IsAny<CancellationToken>())).ReturnsAsync(error3);

        var composite = new TokenContextValidatorComposite([
            validator1.Object,
            validator2.Object,
            validator3.Object
        ]);
        var context = CreateContext();

        var error = await composite.ValidateAsync(SingleIssuer.Tenant, context, TestContext.Current.CancellationToken);

        Assert.Same(error3, error);
        validator1.Verify(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<TokenValidationContext>(), It.IsAny<CancellationToken>()), Times.Once);
        validator2.Verify(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<TokenValidationContext>(), It.IsAny<CancellationToken>()), Times.Once);
        validator3.Verify(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<TokenValidationContext>(), It.IsAny<CancellationToken>()), Times.Once);
    }

    [Fact]
    public async Task ValidateAsync_ShouldCallValidatorsInOrder()
    {
        var callOrder = new List<int>();
        var validator1 = new Mock<ITokenContextValidator>(MockBehavior.Strict);
        var validator2 = new Mock<ITokenContextValidator>(MockBehavior.Strict);
        var validator3 = new Mock<ITokenContextValidator>(MockBehavior.Strict);

        validator1
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<TokenValidationContext>(), It.IsAny<CancellationToken>()))
            .Callback(new Action<TenantDefinition, TokenValidationContext, CancellationToken>((_, _, _) => callOrder.Add(1)))
            .ReturnsAsync((OidcError?)null);
        validator2
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<TokenValidationContext>(), It.IsAny<CancellationToken>()))
            .Callback(new Action<TenantDefinition, TokenValidationContext, CancellationToken>((_, _, _) => callOrder.Add(2)))
            .ReturnsAsync((OidcError?)null);
        validator3
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<TokenValidationContext>(), It.IsAny<CancellationToken>()))
            .Callback(new Action<TenantDefinition, TokenValidationContext, CancellationToken>((_, _, _) => callOrder.Add(3)))
            .ReturnsAsync((OidcError?)null);

        var composite = new TokenContextValidatorComposite([
            validator1.Object,
            validator2.Object,
            validator3.Object
        ]);
        var context = CreateContext();

        await composite.ValidateAsync(SingleIssuer.Tenant, context, TestContext.Current.CancellationToken);

        Assert.Equal(new[] { 1, 2, 3 }, callOrder);
    }

    [Fact]
    public async Task ValidateAsync_ShouldPassSameContextToAllValidators()
    {
        var capturedContexts = new List<TokenValidationContext>();
        var validator1 = new Mock<ITokenContextValidator>(MockBehavior.Strict);
        var validator2 = new Mock<ITokenContextValidator>(MockBehavior.Strict);

        validator1
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<TokenValidationContext>(), It.IsAny<CancellationToken>()))
            .Callback(new Action<TenantDefinition, TokenValidationContext, CancellationToken>((_, ctx, _) => capturedContexts.Add(ctx)))
            .ReturnsAsync((OidcError?)null);
        validator2
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<TokenValidationContext>(), It.IsAny<CancellationToken>()))
            .Callback(new Action<TenantDefinition, TokenValidationContext, CancellationToken>((_, ctx, _) => capturedContexts.Add(ctx)))
            .ReturnsAsync((OidcError?)null);

        var composite = new TokenContextValidatorComposite([
            validator1.Object,
            validator2.Object
        ]);
        var context = CreateContext();

        await composite.ValidateAsync(SingleIssuer.Tenant, context, TestContext.Current.CancellationToken);

        Assert.Equal(2, capturedContexts.Count);
        Assert.Same(context, capturedContexts[0]);
        Assert.Same(context, capturedContexts[1]);
    }

    [Fact]
    public async Task ValidateAsync_WithSingleValidator_ShouldWork()
    {
        var validator = new Mock<ITokenContextValidator>(MockBehavior.Strict);
        validator.Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<TokenValidationContext>(), It.IsAny<CancellationToken>())).ReturnsAsync((OidcError?)null);

        var composite = new TokenContextValidatorComposite([validator.Object]);
        var context = CreateContext();

        var error = await composite.ValidateAsync(SingleIssuer.Tenant, context, TestContext.Current.CancellationToken);

        Assert.Null(error);
        validator.Verify(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<TokenValidationContext>(), It.IsAny<CancellationToken>()), Times.Once);
    }
}
