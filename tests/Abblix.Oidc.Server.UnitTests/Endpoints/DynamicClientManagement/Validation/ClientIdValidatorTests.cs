// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Threading.Tasks;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.DynamicClientManagement.Validation;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Model;
using Microsoft.Extensions.Logging;
using Moq;
using Xunit;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Abblix.Oidc.Server.Features.MultiTenancy;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.DynamicClientManagement.Validation;

public class ClientIdValidatorTests
{
    private readonly Mock<IClientInfoProvider> _clientInfoProvider;
    private readonly Mock<ILogger<ClientIdValidator>> _logger;
    private readonly ClientIdValidator _validator;

    public ClientIdValidatorTests()
    {
        _clientInfoProvider = new Mock<IClientInfoProvider>(MockBehavior.Strict);
        _logger = new Mock<ILogger<ClientIdValidator>>();
        _validator = new ClientIdValidator(_logger.Object, _clientInfoProvider.Object);
    }

    private ClientRegistrationValidationContext CreateContext(string? clientId = null)
    {
        var request = new ClientRegistrationRequest
        {
            RedirectUris = [TestConstants.DefaultRedirectUri],
            ClientId = clientId
        };

        return new ClientRegistrationValidationContext(request);
    }

    [Fact]
    public async Task ValidateAsync_WithNoClientId_ShouldReturnNull()
    {
        var context = CreateContext(clientId: null);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        _clientInfoProvider.Verify(p => p.FindClientAsync(It.IsAny<TenantDefinition>(), It.IsAny<string>()), Times.Never);
    }

    [Fact]
    public async Task ValidateAsync_WithEmptyClientId_ShouldReturnNull()
    {
        var context = CreateContext(clientId: string.Empty);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        _clientInfoProvider.Verify(p => p.FindClientAsync(It.IsAny<TenantDefinition>(), It.IsAny<string>()), Times.Never);
    }

    [Fact]
    public async Task ValidateAsync_WithWhitespaceClientId_ShouldCheckIfRegistered()
    {
        var context = CreateContext(clientId: "   ");

        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, "   "))
            .ReturnsAsync(ClientAbsence.Unknown);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        _clientInfoProvider.Verify(p => p.FindClientAsync(TestTenant.Matched, "   "), Times.Once);
    }

    [Fact]
    public async Task ValidateAsync_WithUnregisteredClientId_ShouldReturnNull()
    {
        var context = CreateContext(clientId: "new-client");

        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, "new-client"))
            .ReturnsAsync(ClientAbsence.Unknown);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        _clientInfoProvider.Verify(p => p.FindClientAsync(TestTenant.Matched, "new-client"), Times.Once);
    }

    [Fact]
    public async Task ValidateAsync_WithAlreadyRegisteredClientId_ShouldReturnInvalidClientMetadata()
    {
        var context = CreateContext(clientId: "existing-client");

        var existingClient = new ClientInfo("existing-client");

        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, "existing-client"))
            .ReturnsAsync(existingClient);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.NotNull(result);
        Assert.Equal(ErrorCodes.InvalidClientMetadata, result.Error);
        Assert.Contains("already registered", result.ErrorDescription);
        Assert.Contains("existing-client", result.ErrorDescription);
    }

    [Fact]
    public async Task ValidateAsync_ShouldCallClientInfoProvider()
    {
        var context = CreateContext(clientId: "test-client");

        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, "test-client"))
            .ReturnsAsync(ClientAbsence.Unknown);

        await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        _clientInfoProvider.Verify(p => p.FindClientAsync(TestTenant.Matched, "test-client"), Times.Once);
    }

    [Fact]
    public async Task ValidateAsync_WithDifferentCaseClientId_ShouldCheckExactCase()
    {
        var context = CreateContext(clientId: "TestClient");

        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, "TestClient"))
            .ReturnsAsync(ClientAbsence.Unknown);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
        _clientInfoProvider.Verify(p => p.FindClientAsync(TestTenant.Matched, "TestClient"), Times.Once);
    }

    [Fact]
    public async Task ValidateAsync_WithSpecialCharactersInClientId_ShouldValidate()
    {
        var context = CreateContext(clientId: "client-123_456.test");

        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, "client-123_456.test"))
            .ReturnsAsync(ClientAbsence.Unknown);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithUuidClientId_ShouldValidate()
    {
        var uuid = "550e8400-e29b-41d4-a716-446655440000";
        var context = CreateContext(clientId: uuid);

        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, uuid))
            .ReturnsAsync(ClientAbsence.Unknown);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithLongClientId_ShouldValidate()
    {
        var longClientId = new string('a', 256);
        var context = CreateContext(clientId: longClientId);

        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, longClientId))
            .ReturnsAsync(ClientAbsence.Unknown);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }

    [Fact]
    public async Task ValidateAsync_WithSingleCharacterClientId_ShouldValidate()
    {
        var context = CreateContext(clientId: "a");

        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, "a"))
            .ReturnsAsync(ClientAbsence.Unknown);

        var result = await _validator.ValidateAsync(SingleIssuer.Tenant, context);

        Assert.Null(result);
    }
}
