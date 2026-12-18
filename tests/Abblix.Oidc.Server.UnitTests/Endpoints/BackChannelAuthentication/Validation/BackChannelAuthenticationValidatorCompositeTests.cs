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
using Abblix.Oidc.Server.Endpoints.BackChannelAuthentication.Validation;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Model;
using Moq;
using Xunit;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.BackChannelAuthentication.Validation;

public class BackChannelAuthenticationValidatorCompositeTests
{
    private BackChannelAuthenticationValidationContext CreateContext()
    {
        var request = new BackChannelAuthenticationRequest
        {
            Scope = [TestConstants.DefaultScope],
            LoginHint = "user@example.com"
        };

        var clientRequest = new ClientRequest { ClientId = "test-client" };

        return new BackChannelAuthenticationValidationContext(request, clientRequest)
        {
            ClientInfo = new ClientInfo("test-client")
        };
    }

    [Fact]
    public async Task ValidateAsync_WithAllValidatorsPassing_ShouldReturnNull()
    {
        var validator1 = new Mock<IBackChannelAuthenticationContextValidator>(MockBehavior.Strict);
        var validator2 = new Mock<IBackChannelAuthenticationContextValidator>(MockBehavior.Strict);
        var validator3 = new Mock<IBackChannelAuthenticationContextValidator>(MockBehavior.Strict);

        validator1.Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<BackChannelAuthenticationValidationContext>()))
            .ReturnsAsync((OidcError?)null);
        validator2.Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<BackChannelAuthenticationValidationContext>()))
            .ReturnsAsync((OidcError?)null);
        validator3.Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<BackChannelAuthenticationValidationContext>()))
            .ReturnsAsync((OidcError?)null);

        var composite = new BackChannelAuthenticationValidatorComposite([
            validator1.Object,
            validator2.Object,
            validator3.Object
        ]);

        var context = CreateContext();

        var result = await composite.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        validator1.Verify(v => v.ValidateAsync(TestTenant.Matched, context), Times.Once);
        validator2.Verify(v => v.ValidateAsync(TestTenant.Matched, context), Times.Once);
        validator3.Verify(v => v.ValidateAsync(TestTenant.Matched, context), Times.Once);
    }

    [Fact]
    public async Task ValidateAsync_WithFirstValidatorFailing_ShouldReturnErrorWithoutCallingOthers()
    {
        var error = new OidcError(ErrorCodes.InvalidRequest, "First validator failed");

        var validator1 = new Mock<IBackChannelAuthenticationContextValidator>(MockBehavior.Strict);
        var validator2 = new Mock<IBackChannelAuthenticationContextValidator>(MockBehavior.Strict);
        var validator3 = new Mock<IBackChannelAuthenticationContextValidator>(MockBehavior.Strict);

        validator1.Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<BackChannelAuthenticationValidationContext>()))
            .ReturnsAsync(error);

        var composite = new BackChannelAuthenticationValidatorComposite([
            validator1.Object,
            validator2.Object,
            validator3.Object
        ]);

        var context = CreateContext();

        var result = await composite.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Same(error, result);
        validator1.Verify(v => v.ValidateAsync(TestTenant.Matched, context), Times.Once);
        validator2.Verify(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<BackChannelAuthenticationValidationContext>()), Times.Never);
        validator3.Verify(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<BackChannelAuthenticationValidationContext>()), Times.Never);
    }

    [Fact]
    public async Task ValidateAsync_WithSecondValidatorFailing_ShouldStopAtSecond()
    {
        var error = new OidcError(ErrorCodes.InvalidScope, "Second validator failed");

        var validator1 = new Mock<IBackChannelAuthenticationContextValidator>(MockBehavior.Strict);
        var validator2 = new Mock<IBackChannelAuthenticationContextValidator>(MockBehavior.Strict);
        var validator3 = new Mock<IBackChannelAuthenticationContextValidator>(MockBehavior.Strict);

        validator1.Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<BackChannelAuthenticationValidationContext>()))
            .ReturnsAsync((OidcError?)null);
        validator2.Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<BackChannelAuthenticationValidationContext>()))
            .ReturnsAsync(error);

        var composite = new BackChannelAuthenticationValidatorComposite([
            validator1.Object,
            validator2.Object,
            validator3.Object
        ]);

        var context = CreateContext();

        var result = await composite.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Same(error, result);
        validator1.Verify(v => v.ValidateAsync(TestTenant.Matched, context), Times.Once);
        validator2.Verify(v => v.ValidateAsync(TestTenant.Matched, context), Times.Once);
        validator3.Verify(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<BackChannelAuthenticationValidationContext>()), Times.Never);
    }

    [Fact]
    public async Task ValidateAsync_WithLastValidatorFailing_ShouldReturnError()
    {
        var error = new OidcError(ErrorCodes.InvalidTarget, "Last validator failed");

        var validator1 = new Mock<IBackChannelAuthenticationContextValidator>(MockBehavior.Strict);
        var validator2 = new Mock<IBackChannelAuthenticationContextValidator>(MockBehavior.Strict);
        var validator3 = new Mock<IBackChannelAuthenticationContextValidator>(MockBehavior.Strict);

        validator1.Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<BackChannelAuthenticationValidationContext>()))
            .ReturnsAsync((OidcError?)null);
        validator2.Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<BackChannelAuthenticationValidationContext>()))
            .ReturnsAsync((OidcError?)null);
        validator3.Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<BackChannelAuthenticationValidationContext>()))
            .ReturnsAsync(error);

        var composite = new BackChannelAuthenticationValidatorComposite([
            validator1.Object,
            validator2.Object,
            validator3.Object
        ]);

        var context = CreateContext();

        var result = await composite.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Same(error, result);
        validator1.Verify(v => v.ValidateAsync(TestTenant.Matched, context), Times.Once);
        validator2.Verify(v => v.ValidateAsync(TestTenant.Matched, context), Times.Once);
        validator3.Verify(v => v.ValidateAsync(TestTenant.Matched, context), Times.Once);
    }

    [Fact]
    public async Task ValidateAsync_WithNoValidators_ShouldReturnNull()
    {
        var composite = new BackChannelAuthenticationValidatorComposite([]);
        var context = CreateContext();

        var result = await composite.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithSingleValidatorPassing_ShouldReturnNull()
    {
        var validator = new Mock<IBackChannelAuthenticationContextValidator>(MockBehavior.Strict);
        validator.Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<BackChannelAuthenticationValidationContext>()))
            .ReturnsAsync((OidcError?)null);

        var composite = new BackChannelAuthenticationValidatorComposite([validator.Object]);
        var context = CreateContext();

        var result = await composite.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        validator.Verify(v => v.ValidateAsync(TestTenant.Matched, context), Times.Once);
    }

    [Fact]
    public async Task ValidateAsync_WithSingleValidatorFailing_ShouldReturnError()
    {
        var error = new OidcError(ErrorCodes.UnauthorizedClient, "Validator failed");

        var validator = new Mock<IBackChannelAuthenticationContextValidator>(MockBehavior.Strict);
        validator.Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<BackChannelAuthenticationValidationContext>()))
            .ReturnsAsync(error);

        var composite = new BackChannelAuthenticationValidatorComposite([validator.Object]);
        var context = CreateContext();

        var result = await composite.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Same(error, result);
        validator.Verify(v => v.ValidateAsync(TestTenant.Matched, context), Times.Once);
    }

    [Fact]
    public async Task ValidateAsync_ShouldPassSameContextToAllValidators()
    {
        BackChannelAuthenticationValidationContext? context1 = null;
        BackChannelAuthenticationValidationContext? context2 = null;
        BackChannelAuthenticationValidationContext? context3 = null;

        var validator1 = new Mock<IBackChannelAuthenticationContextValidator>(MockBehavior.Strict);
        var validator2 = new Mock<IBackChannelAuthenticationContextValidator>(MockBehavior.Strict);
        var validator3 = new Mock<IBackChannelAuthenticationContextValidator>(MockBehavior.Strict);

        validator1.Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<BackChannelAuthenticationValidationContext>()))
            .Callback(new Action<TenantDefinition, BackChannelAuthenticationValidationContext>((_, ctx) => context1 = ctx))
            .ReturnsAsync((OidcError?)null);
        validator2.Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<BackChannelAuthenticationValidationContext>()))
            .Callback(new Action<TenantDefinition, BackChannelAuthenticationValidationContext>((_, ctx) => context2 = ctx))
            .ReturnsAsync((OidcError?)null);
        validator3.Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<BackChannelAuthenticationValidationContext>()))
            .Callback(new Action<TenantDefinition, BackChannelAuthenticationValidationContext>((_, ctx) => context3 = ctx))
            .ReturnsAsync((OidcError?)null);

        var composite = new BackChannelAuthenticationValidatorComposite([
            validator1.Object,
            validator2.Object,
            validator3.Object
        ]);

        var context = CreateContext();

        await composite.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(context1);
        Assert.NotNull(context2);
        Assert.NotNull(context3);
        Assert.Same(context, context1);
        Assert.Same(context, context2);
        Assert.Same(context, context3);
    }

    [Fact]
    public async Task ValidateAsync_ShouldExecuteValidatorsInOrder()
    {
        var executionOrder = new System.Collections.Generic.List<int>();

        var validator1 = new Mock<IBackChannelAuthenticationContextValidator>(MockBehavior.Strict);
        var validator2 = new Mock<IBackChannelAuthenticationContextValidator>(MockBehavior.Strict);
        var validator3 = new Mock<IBackChannelAuthenticationContextValidator>(MockBehavior.Strict);

        validator1.Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<BackChannelAuthenticationValidationContext>()))
            .Callback(new Action<TenantDefinition, BackChannelAuthenticationValidationContext>((_, _) => executionOrder.Add(1)))
            .ReturnsAsync((OidcError?)null);
        validator2.Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<BackChannelAuthenticationValidationContext>()))
            .Callback(new Action<TenantDefinition, BackChannelAuthenticationValidationContext>((_, _) => executionOrder.Add(2)))
            .ReturnsAsync((OidcError?)null);
        validator3.Setup(v => v.ValidateAsync(TestTenant.Matched, It.IsAny<BackChannelAuthenticationValidationContext>()))
            .Callback(new Action<TenantDefinition, BackChannelAuthenticationValidationContext>((_, _) => executionOrder.Add(3)))
            .ReturnsAsync((OidcError?)null);

        var composite = new BackChannelAuthenticationValidatorComposite([
            validator1.Object,
            validator2.Object,
            validator3.Object
        ]);

        var context = CreateContext();

        await composite.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Equal(new[] { 1, 2, 3 }, executionOrder);
    }
}
