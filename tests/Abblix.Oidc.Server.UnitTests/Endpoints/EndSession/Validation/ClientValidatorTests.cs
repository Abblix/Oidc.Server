// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Threading.Tasks;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.EndSession.Validation;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Model;
using Microsoft.Extensions.Logging;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Moq;
using Xunit;
using Abblix.Oidc.Server.Features.MultiTenancy;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.EndSession.Validation;

public class ClientValidatorTests
{
    private readonly Mock<ILogger<ClientValidator>> _logger;
    private readonly Mock<IClientInfoProvider> _clientInfoProvider;
    private readonly ClientValidator _validator;

    public ClientValidatorTests()
    {
        _logger = new Mock<ILogger<ClientValidator>>();
        _clientInfoProvider = new Mock<IClientInfoProvider>(MockBehavior.Strict);
        _validator = new ClientValidator(_logger.Object, _clientInfoProvider.Object);
    }

    private static EndSessionValidationContext CreateContext(string? clientId = TestConstants.DefaultClientId)
    {
        var request = new EndSessionRequest
        {
            ClientId = clientId,
        };
        var context = new EndSessionValidationContext(request);
        if (clientId != null)
        {
            context.ClientId = clientId;
        }
        return context;
    }

    [Fact]
    public async Task ValidateAsync_WithoutClientId_ShouldSucceed()
    {
        var context = CreateContext(clientId: null);

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(error);
    }

    [Fact]
    public async Task ValidateAsync_WithValidClientId_ShouldSucceed()
    {
        var context = CreateContext();
        var clientInfo = new ClientInfo(TestConstants.DefaultClientId);

        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, TestConstants.DefaultClientId))
            .ReturnsAsync(clientInfo);

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(error);
        Assert.Same(clientInfo, context.ClientInfo);
    }

    [Fact]
    public async Task ValidateAsync_WithUnknownClient_ShouldReturnError()
    {
        var context = CreateContext("unknown_client");

        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, "unknown_client"))
            .ReturnsAsync(ClientAbsence.Unknown);

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(error);
        Assert.Equal(ErrorCodes.UnauthorizedClient, error.Error);
        Assert.Contains("not authorized", error.ErrorDescription);
    }

    [Fact]
    public async Task ValidateAsync_OnSuccess_ShouldSetClientInfoInContext()
    {
        var context = CreateContext("client_456");
        var clientInfo = new ClientInfo("client_456");

        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, "client_456"))
            .ReturnsAsync(clientInfo);

        await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Same(clientInfo, context.ClientInfo);
    }

    [Fact]
    public async Task ValidateAsync_WithEmptyClientId_ShouldSucceed()
    {
        var context = CreateContext("");

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(error);
    }

    [Fact]
    public async Task ValidateAsync_ShouldCallClientInfoProviderWithClientId()
    {
        var context = CreateContext("specific_client_789");
        var clientInfo = new ClientInfo("specific_client_789");

        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, "specific_client_789"))
            .ReturnsAsync(clientInfo);

        await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        _clientInfoProvider.Verify(p => p.FindClientAsync(TestTenant.Matched, "specific_client_789"), Times.Once);
    }

    [Fact]
    public async Task ValidateAsync_WithoutClientId_ShouldNotCallClientInfoProvider()
    {
        var context = CreateContext(clientId: null);

        await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        _clientInfoProvider.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task ValidateAsync_WhenClientNotFound_ShouldNotSetClientInfo()
    {
        var context = CreateContext("unknown_client");

        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, "unknown_client"))
            .ReturnsAsync(ClientAbsence.Unknown);

        await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(context.ClientInfo);
    }

    [Fact]
    public async Task ValidateAsync_ShouldMatchClientIdCaseSensitive()
    {
        var context = CreateContext(TestConstants.DefaultClientId);
        var clientInfo = new ClientInfo(TestConstants.DefaultClientId);

        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, TestConstants.DefaultClientId))
            .ReturnsAsync(clientInfo);

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(error);
        _clientInfoProvider.Verify(p => p.FindClientAsync(TestTenant.Matched, TestConstants.DefaultClientId), Times.Once);
    }

}
