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
using Abblix.Oidc.Server.Endpoints.EndSession.Validation;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Model;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.EndSession.Validation;

public class EndSessionContextValidatorCompositeTests
{
    private static EndSessionValidationContext CreateContext()
    {
        var request = new EndSessionRequest();
        return new EndSessionValidationContext(request);
    }

    [Fact]
    public async Task ValidateAsync_WithNoValidators_ShouldSucceed()
    {
        var validator = new EndSessionContextValidatorComposite([]);
        var context = CreateContext();

        var error = await validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(error);
    }

    [Fact]
    public async Task ValidateAsync_WithAllValidatorsSucceeding_ShouldSucceed()
    {
        var validator1 = new Mock<IEndSessionContextValidator>(MockBehavior.Strict);
        var validator2 = new Mock<IEndSessionContextValidator>(MockBehavior.Strict);
        var validator3 = new Mock<IEndSessionContextValidator>(MockBehavior.Strict);

        validator1.Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<EndSessionValidationContext>())).ReturnsAsync((OidcError?)null);
        validator2.Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<EndSessionValidationContext>())).ReturnsAsync((OidcError?)null);
        validator3.Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<EndSessionValidationContext>())).ReturnsAsync((OidcError?)null);

        var composite = new EndSessionContextValidatorComposite([
            validator1.Object,
            validator2.Object,
            validator3.Object
        ]);
        var context = CreateContext();

        var error = await composite.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(error);
        validator1.Verify(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<EndSessionValidationContext>()), Times.Once);
        validator2.Verify(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<EndSessionValidationContext>()), Times.Once);
        validator3.Verify(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<EndSessionValidationContext>()), Times.Once);
    }

    [Fact]
    public async Task ValidateAsync_WhenFirstValidatorFails_ShouldReturnError()
    {
        var error1 = new OidcError(ErrorCodes.InvalidRequest, "First validator error");
        var validator1 = new Mock<IEndSessionContextValidator>(MockBehavior.Strict);
        var validator2 = new Mock<IEndSessionContextValidator>(MockBehavior.Strict);

        validator1.Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<EndSessionValidationContext>())).ReturnsAsync(error1);

        var composite = new EndSessionContextValidatorComposite([
            validator1.Object,
            validator2.Object
        ]);
        var context = CreateContext();

        var error = await composite.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Same(error1, error);
        validator1.Verify(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<EndSessionValidationContext>()), Times.Once);
        validator2.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task ValidateAsync_WhenMiddleValidatorFails_ShouldReturnError()
    {
        var error2 = new OidcError(ErrorCodes.InvalidClient, "Second validator error");
        var validator1 = new Mock<IEndSessionContextValidator>(MockBehavior.Strict);
        var validator2 = new Mock<IEndSessionContextValidator>(MockBehavior.Strict);
        var validator3 = new Mock<IEndSessionContextValidator>(MockBehavior.Strict);

        validator1.Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<EndSessionValidationContext>())).ReturnsAsync((OidcError?)null);
        validator2.Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<EndSessionValidationContext>())).ReturnsAsync(error2);

        var composite = new EndSessionContextValidatorComposite([
            validator1.Object,
            validator2.Object,
            validator3.Object
        ]);
        var context = CreateContext();

        var error = await composite.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Same(error2, error);
        validator1.Verify(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<EndSessionValidationContext>()), Times.Once);
        validator2.Verify(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<EndSessionValidationContext>()), Times.Once);
        validator3.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task ValidateAsync_WhenLastValidatorFails_ShouldReturnError()
    {
        var error3 = new OidcError(ErrorCodes.UnauthorizedClient, "Third validator error");
        var validator1 = new Mock<IEndSessionContextValidator>(MockBehavior.Strict);
        var validator2 = new Mock<IEndSessionContextValidator>(MockBehavior.Strict);
        var validator3 = new Mock<IEndSessionContextValidator>(MockBehavior.Strict);

        validator1.Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<EndSessionValidationContext>())).ReturnsAsync((OidcError?)null);
        validator2.Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<EndSessionValidationContext>())).ReturnsAsync((OidcError?)null);
        validator3.Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<EndSessionValidationContext>())).ReturnsAsync(error3);

        var composite = new EndSessionContextValidatorComposite([
            validator1.Object,
            validator2.Object,
            validator3.Object
        ]);
        var context = CreateContext();

        var error = await composite.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Same(error3, error);
        validator1.Verify(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<EndSessionValidationContext>()), Times.Once);
        validator2.Verify(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<EndSessionValidationContext>()), Times.Once);
        validator3.Verify(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<EndSessionValidationContext>()), Times.Once);
    }

    [Fact]
    public async Task ValidateAsync_ShouldCallValidatorsInOrder()
    {
        var callOrder = new System.Collections.Generic.List<int>();
        var validator1 = new Mock<IEndSessionContextValidator>(MockBehavior.Strict);
        var validator2 = new Mock<IEndSessionContextValidator>(MockBehavior.Strict);
        var validator3 = new Mock<IEndSessionContextValidator>(MockBehavior.Strict);

        validator1
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<EndSessionValidationContext>()))
            .Callback(new Action<TenantDefinition, EndSessionValidationContext>((_, _) => callOrder.Add(1)))
            .ReturnsAsync((OidcError?)null);
        validator2
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<EndSessionValidationContext>()))
            .Callback(new Action<TenantDefinition, EndSessionValidationContext>((_, _) => callOrder.Add(2)))
            .ReturnsAsync((OidcError?)null);
        validator3
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<EndSessionValidationContext>()))
            .Callback(new Action<TenantDefinition, EndSessionValidationContext>((_, _) => callOrder.Add(3)))
            .ReturnsAsync((OidcError?)null);

        var composite = new EndSessionContextValidatorComposite([
            validator1.Object,
            validator2.Object,
            validator3.Object
        ]);
        var context = CreateContext();

        await composite.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Equal(new[] { 1, 2, 3 }, callOrder);
    }

    [Fact]
    public async Task ValidateAsync_ShouldPassSameContextToAllValidators()
    {
        var capturedContexts = new System.Collections.Generic.List<EndSessionValidationContext>();
        var validator1 = new Mock<IEndSessionContextValidator>(MockBehavior.Strict);
        var validator2 = new Mock<IEndSessionContextValidator>(MockBehavior.Strict);

        validator1
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<EndSessionValidationContext>()))
            .Callback(new Action<TenantDefinition, EndSessionValidationContext>((_, ctx) => capturedContexts.Add(ctx)))
            .ReturnsAsync((OidcError?)null);
        validator2
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<EndSessionValidationContext>()))
            .Callback(new Action<TenantDefinition, EndSessionValidationContext>((_, ctx) => capturedContexts.Add(ctx)))
            .ReturnsAsync((OidcError?)null);

        var composite = new EndSessionContextValidatorComposite([
            validator1.Object,
            validator2.Object
        ]);
        var context = CreateContext();

        await composite.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Equal(2, capturedContexts.Count);
        Assert.Same(context, capturedContexts[0]);
        Assert.Same(context, capturedContexts[1]);
    }

    [Fact]
    public async Task ValidateAsync_ShouldPreserveContextModifications()
    {
        var validator1 = new Mock<IEndSessionContextValidator>(MockBehavior.Strict);
        var validator2 = new Mock<IEndSessionContextValidator>(MockBehavior.Strict);

        validator1
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<EndSessionValidationContext>()))
            .Callback(new Action<TenantDefinition, EndSessionValidationContext>((_, ctx) => ctx.ClientId = "modified_client"))
            .ReturnsAsync((OidcError?)null);
        validator2
            .Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<EndSessionValidationContext>()))
            .ReturnsAsync((OidcError?)null);

        var composite = new EndSessionContextValidatorComposite([
            validator1.Object,
            validator2.Object
        ]);
        var context = CreateContext();

        await composite.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Equal("modified_client", context.ClientId);
        validator2.Verify(v => v.ValidateAsync(TestTenant.Matched, It.Is<EndSessionValidationContext>(c => c.ClientId == "modified_client")), Times.Once);
    }

    [Fact]
    public async Task ValidateAsync_WithSingleValidator_ShouldWork()
    {
        var validator = new Mock<IEndSessionContextValidator>(MockBehavior.Strict);
        validator.Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<EndSessionValidationContext>())).ReturnsAsync((OidcError?)null);

        var composite = new EndSessionContextValidatorComposite([validator.Object]);
        var context = CreateContext();

        var error = await composite.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(error);
        validator.Verify(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<EndSessionValidationContext>()), Times.Once);
    }
}
