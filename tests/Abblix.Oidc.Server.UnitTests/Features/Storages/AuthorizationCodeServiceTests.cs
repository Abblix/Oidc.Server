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
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.RandomGenerators;
using Abblix.Oidc.Server.Features.Storages;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.Storages;

public class AuthorizationCodeServiceTests
{
    private readonly Mock<IAuthorizationCodeGenerator> _codeGenerator;
    private readonly Mock<IEntityStorage> _storage;
    private readonly Mock<IEntityStorageKeyFactory> _keyFactory;
    private readonly AuthorizationCodeService _service;

    public AuthorizationCodeServiceTests()
    {
        _codeGenerator = new Mock<IAuthorizationCodeGenerator>(MockBehavior.Strict);
        _storage = new Mock<IEntityStorage>(MockBehavior.Strict);
        _keyFactory = new Mock<IEntityStorageKeyFactory>(MockBehavior.Strict);

        _keyFactory
            .Setup(kf => kf.AuthorizedGrantKey(TestTenant.Matched, It.IsAny<string>()))
            .Returns<TenantDefinition, string>((_, code) => $"Abblix.Oidc.Server:Grant:{code}");

        _service = new AuthorizationCodeService(
            _codeGenerator.Object,
            _storage.Object,
            _keyFactory.Object);
    }

    private static AuthorizedGrant CreateGrant()
    {
        var session = new AuthSession(
            Subject: "user_123",
            SessionId: "session_123",
            AuthenticationTime: TimeProvider.System.GetUtcNow(),
            IdentityProvider: "local");

        var context = new AuthorizationContext(
            clientId: TestConstants.DefaultClientId,
            scope: [],
            requestedClaims: null);

        return new AuthorizedGrant(session, context);
    }

    [Fact]
    public async Task GenerateAuthorizationCodeAsync_ShouldReturnGeneratedCode()
    {
        var expectedCode = "auth_code_123";
        var grant = CreateGrant();
        var expiresIn = TimeSpan.FromMinutes(10);

        _codeGenerator
            .Setup(g => g.GenerateAuthorizationCode())
            .Returns(expectedCode);

        _storage
            .Setup(s => s.SetAsync(
                It.IsAny<string>(),
                It.IsAny<AuthorizedGrant>(),
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .Returns(Task.CompletedTask);

        var result = await _service.GenerateAuthorizationCodeAsync(SingleIssuer.Tenant, grant, expiresIn);

        Assert.Equal(expectedCode, result);
    }

    [Fact]
    public async Task GenerateAuthorizationCodeAsync_ShouldCallGeneratorOnce()
    {
        var grant = CreateGrant();
        var expiresIn = TimeSpan.FromMinutes(10);

        _codeGenerator
            .Setup(g => g.GenerateAuthorizationCode())
            .Returns("code_123");

        _storage
            .Setup(s => s.SetAsync(
                It.IsAny<string>(),
                It.IsAny<AuthorizedGrant>(),
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .Returns(Task.CompletedTask);

        await _service.GenerateAuthorizationCodeAsync(SingleIssuer.Tenant, grant, expiresIn);

        _codeGenerator.Verify(g => g.GenerateAuthorizationCode(), Times.Once);
    }

    [Fact]
    public async Task GenerateAuthorizationCodeAsync_ShouldUseCorrectKeyFormat()
    {
        var code = "test_code";
        var grant = CreateGrant();
        var expiresIn = TimeSpan.FromMinutes(10);
        string? capturedKey = null;

        _codeGenerator
            .Setup(g => g.GenerateAuthorizationCode())
            .Returns(code);

        _storage
            .Setup(s => s.SetAsync(
                It.IsAny<string>(),
                It.IsAny<AuthorizedGrant>(),
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .Callback<string, AuthorizedGrant, StorageOptions, System.Threading.CancellationToken?>(
                (key, _, _, _) => capturedKey = key)
            .Returns(Task.CompletedTask);

        await _service.GenerateAuthorizationCodeAsync(SingleIssuer.Tenant, grant, expiresIn);

        Assert.Equal($"Abblix.Oidc.Server:Grant:{code}", capturedKey);
    }

    [Fact]
    public async Task GenerateAuthorizationCodeAsync_ShouldStoreGrant()
    {
        var code = "code_123";
        var grant = CreateGrant();
        var expiresIn = TimeSpan.FromMinutes(10);
        AuthorizedGrant? capturedGrant = null;

        _codeGenerator
            .Setup(g => g.GenerateAuthorizationCode())
            .Returns(code);

        _storage
            .Setup(s => s.SetAsync(
                It.IsAny<string>(),
                It.IsAny<AuthorizedGrant>(),
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .Callback<string, AuthorizedGrant, StorageOptions, System.Threading.CancellationToken?>(
                (_, g, _, _) => capturedGrant = g)
            .Returns(Task.CompletedTask);

        await _service.GenerateAuthorizationCodeAsync(SingleIssuer.Tenant, grant, expiresIn);

        Assert.Same(grant, capturedGrant);
    }

    [Fact]
    public async Task GenerateAuthorizationCodeAsync_ShouldSetExpiration()
    {
        var code = "code_123";
        var grant = CreateGrant();
        var expiresIn = TimeSpan.FromMinutes(10);
        StorageOptions? capturedOptions = null;

        _codeGenerator
            .Setup(g => g.GenerateAuthorizationCode())
            .Returns(code);

        _storage
            .Setup(s => s.SetAsync(
                It.IsAny<string>(),
                It.IsAny<AuthorizedGrant>(),
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .Callback<string, AuthorizedGrant, StorageOptions, System.Threading.CancellationToken?>(
                (_, _, options, _) => capturedOptions = options)
            .Returns(Task.CompletedTask);

        await _service.GenerateAuthorizationCodeAsync(SingleIssuer.Tenant, grant, expiresIn);

        Assert.NotNull(capturedOptions);
        Assert.Equal(expiresIn, capturedOptions.AbsoluteExpirationRelativeToNow);
    }

    [Fact]
    public async Task GenerateAuthorizationCodeAsync_MultipleCalls_ShouldProduceUniqueCodes()
    {
        var grant = CreateGrant();
        var expiresIn = TimeSpan.FromMinutes(10);

        _codeGenerator
            .SetupSequence(g => g.GenerateAuthorizationCode())
            .Returns("code_1")
            .Returns("code_2")
            .Returns("code_3");

        _storage
            .Setup(s => s.SetAsync(
                It.IsAny<string>(),
                It.IsAny<AuthorizedGrant>(),
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .Returns(Task.CompletedTask);

        var code1 = await _service.GenerateAuthorizationCodeAsync(SingleIssuer.Tenant, grant, expiresIn);
        var code2 = await _service.GenerateAuthorizationCodeAsync(SingleIssuer.Tenant, grant, expiresIn);
        var code3 = await _service.GenerateAuthorizationCodeAsync(SingleIssuer.Tenant, grant, expiresIn);

        Assert.NotEqual(code1, code2);
        Assert.NotEqual(code2, code3);
        Assert.NotEqual(code1, code3);
    }

    [Fact]
    public async Task AuthorizeByCodeAsync_WithValidCode_ShouldReturnGrant()
    {
        var code = "valid_code";
        var expectedGrant = CreateGrant();

        _storage
            .Setup(s => s.GetAsync<AuthorizedGrant>(
                $"Abblix.Oidc.Server:Grant:{code}",
                false,
                It.IsAny<System.Threading.CancellationToken?>()))
            .ReturnsAsync(expectedGrant);

        var result = await _service.AuthorizeByCodeAsync(SingleIssuer.Tenant, code);

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.Same(expectedGrant, grant);
    }

    [Fact]
    public async Task AuthorizeByCodeAsync_WithInvalidCode_ShouldReturnError()
    {
        var code = "invalid_code";

        _storage
            .Setup(s => s.GetAsync<AuthorizedGrant>(
                $"Abblix.Oidc.Server:Grant:{code}",
                false,
                It.IsAny<System.Threading.CancellationToken?>()))
            .ReturnsAsync((AuthorizedGrant?)null);

        var result = await _service.AuthorizeByCodeAsync(SingleIssuer.Tenant, code);

        Assert.True(result.TryGetFailure(out var error));
        Assert.NotNull(error);
    }

    [Fact]
    public async Task AuthorizeByCodeAsync_WithInvalidCode_ShouldReturnInvalidGrantError()
    {
        var code = "invalid_code";

        _storage
            .Setup(s => s.GetAsync<AuthorizedGrant>(
                $"Abblix.Oidc.Server:Grant:{code}",
                false,
                It.IsAny<System.Threading.CancellationToken?>()))
            .ReturnsAsync((AuthorizedGrant?)null);

        var result = await _service.AuthorizeByCodeAsync(SingleIssuer.Tenant, code);

        var error = result.GetFailure();
        Assert.Equal(ErrorCodes.InvalidGrant, error.Error);
    }

    [Fact]
    public async Task AuthorizeByCodeAsync_WithInvalidCode_ShouldIncludeErrorDescription()
    {
        var code = "invalid_code";

        _storage
            .Setup(s => s.GetAsync<AuthorizedGrant>(
                $"Abblix.Oidc.Server:Grant:{code}",
                false,
                It.IsAny<System.Threading.CancellationToken?>()))
            .ReturnsAsync((AuthorizedGrant?)null);

        var result = await _service.AuthorizeByCodeAsync(SingleIssuer.Tenant, code);

        var error = result.GetFailure();
        Assert.Contains("invalid", error.ErrorDescription, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task AuthorizeByCodeAsync_ShouldNotRemoveOnRetrieval()
    {
        var code = "test_code";
        var grant = CreateGrant();
        bool? capturedRemoveOnRetrieval = null;

        _storage
            .Setup(s => s.GetAsync<AuthorizedGrant>(
                It.IsAny<string>(),
                It.IsAny<bool>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .Callback<string, bool, System.Threading.CancellationToken?>(
                (_, remove, _) => capturedRemoveOnRetrieval = remove)
            .ReturnsAsync(grant);

        await _service.AuthorizeByCodeAsync(SingleIssuer.Tenant, code);

        Assert.False(capturedRemoveOnRetrieval);
    }

    [Fact]
    public async Task AuthorizeByCodeAsync_ShouldUseCorrectKeyFormat()
    {
        var code = "test_code";
        var grant = CreateGrant();

        _storage
            .Setup(s => s.GetAsync<AuthorizedGrant>(
                $"Abblix.Oidc.Server:Grant:{code}",
                false,
                It.IsAny<System.Threading.CancellationToken?>()))
            .ReturnsAsync(grant);

        await _service.AuthorizeByCodeAsync(SingleIssuer.Tenant, code);

        _storage.Verify(
            s => s.GetAsync<AuthorizedGrant>(
                $"Abblix.Oidc.Server:Grant:{code}",
                false,
                It.IsAny<System.Threading.CancellationToken?>()),
            Times.Once);
    }

    [Fact]
    public async Task RemoveAuthorizationCodeAsync_ShouldGetAndRemoveAtomically()
    {
        var code = "code_to_remove";
        var grant = CreateGrant();
        bool? capturedRemoveOnRetrieval = null;

        _storage
            .Setup(s => s.GetAsync<AuthorizedGrant>(
                It.IsAny<string>(),
                It.IsAny<bool>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .Callback<string, bool, System.Threading.CancellationToken?>(
                (_, remove, _) => capturedRemoveOnRetrieval = remove)
            .ReturnsAsync(grant);

        var result = await _service.RemoveAuthorizationCodeAsync(SingleIssuer.Tenant, code);

        Assert.True(capturedRemoveOnRetrieval);
        Assert.True(result.TryGetSuccess(out var claimed));
        Assert.Same(grant, claimed);
    }

    [Fact]
    public async Task RemoveAuthorizationCodeAsync_WithAbsentCode_ReturnsFailure()
    {
        var code = "missing_code";
        _storage
            .Setup(s => s.GetAsync<AuthorizedGrant>(
                It.IsAny<string>(),
                It.IsAny<bool>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .ReturnsAsync((AuthorizedGrant?)null);

        var result = await _service.RemoveAuthorizationCodeAsync(SingleIssuer.Tenant, code);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidGrant, error.Error);
    }

    [Fact]
    public async Task RemoveAuthorizationCodeAsync_ShouldUseCorrectKeyFormat()
    {
        var code = "test_code";
        string? capturedKey = null;

        _storage
            .Setup(s => s.GetAsync<AuthorizedGrant>(
                It.IsAny<string>(),
                It.IsAny<bool>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .Callback<string, bool, System.Threading.CancellationToken?>(
                (key, _, _) => capturedKey = key)
            .ReturnsAsync(CreateGrant());

        await _service.RemoveAuthorizationCodeAsync(SingleIssuer.Tenant, code);

        Assert.Equal($"Abblix.Oidc.Server:Grant:{code}", capturedKey);
    }

    [Fact]
    public async Task UpdateAuthorizationGrantAsync_ShouldUpdateGrant()
    {
        var code = "existing_code";
        var updatedGrant = CreateGrant();
        var expiresIn = TimeSpan.FromMinutes(5);
        AuthorizedGrant? capturedGrant = null;

        _storage
            .Setup(s => s.SetAsync(
                It.IsAny<string>(),
                It.IsAny<AuthorizedGrant>(),
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .Callback<string, AuthorizedGrant, StorageOptions, System.Threading.CancellationToken?>(
                (_, grant, _, _) => capturedGrant = grant)
            .Returns(Task.CompletedTask);

        await _service.UpdateAuthorizationGrantAsync(SingleIssuer.Tenant, code, updatedGrant, expiresIn);

        Assert.Same(updatedGrant, capturedGrant);
    }

    [Fact]
    public async Task UpdateAuthorizationGrantAsync_ShouldUseCorrectKeyFormat()
    {
        var code = "test_code";
        var grant = CreateGrant();
        var expiresIn = TimeSpan.FromMinutes(5);
        string? capturedKey = null;

        _storage
            .Setup(s => s.SetAsync(
                It.IsAny<string>(),
                It.IsAny<AuthorizedGrant>(),
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .Callback<string, AuthorizedGrant, StorageOptions, System.Threading.CancellationToken?>(
                (key, _, _, _) => capturedKey = key)
            .Returns(Task.CompletedTask);

        await _service.UpdateAuthorizationGrantAsync(SingleIssuer.Tenant, code, grant, expiresIn);

        Assert.Equal($"Abblix.Oidc.Server:Grant:{code}", capturedKey);
    }

    [Fact]
    public async Task UpdateAuthorizationGrantAsync_ShouldSetExpiration()
    {
        var code = "test_code";
        var grant = CreateGrant();
        var expiresIn = TimeSpan.FromMinutes(5);
        StorageOptions? capturedOptions = null;

        _storage
            .Setup(s => s.SetAsync(
                It.IsAny<string>(),
                It.IsAny<AuthorizedGrant>(),
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .Callback<string, AuthorizedGrant, StorageOptions, System.Threading.CancellationToken?>(
                (_, _, options, _) => capturedOptions = options)
            .Returns(Task.CompletedTask);

        await _service.UpdateAuthorizationGrantAsync(SingleIssuer.Tenant, code, grant, expiresIn);

        Assert.NotNull(capturedOptions);
        Assert.Equal(expiresIn, capturedOptions.AbsoluteExpirationRelativeToNow);
    }

    [Fact]
    public async Task UpdateAuthorizationGrantAsync_ShouldOverwritePreviousData()
    {
        var code = "test_code";
        var originalGrant = CreateGrant();
        var updatedGrant = CreateGrant();
        var expiresIn = TimeSpan.FromMinutes(5);

        _storage
            .Setup(s => s.SetAsync(
                It.IsAny<string>(),
                It.IsAny<AuthorizedGrant>(),
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .Returns(Task.CompletedTask);

        await _service.UpdateAuthorizationGrantAsync(SingleIssuer.Tenant, code, originalGrant, expiresIn);
        await _service.UpdateAuthorizationGrantAsync(SingleIssuer.Tenant, code, updatedGrant, expiresIn);

        _storage.Verify(
            s => s.SetAsync(
                $"Abblix.Oidc.Server:Grant:{code}",
                It.IsAny<AuthorizedGrant>(),
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()),
            Times.Exactly(2));
    }

    [Fact]
    public async Task CompleteFlow_GenerateAuthorizeRemove_ShouldWorkCorrectly()
    {
        var code = "flow_code";
        var grant = CreateGrant();
        var expiresIn = TimeSpan.FromMinutes(10);

        _codeGenerator
            .Setup(g => g.GenerateAuthorizationCode())
            .Returns(code);

        _storage
            .Setup(s => s.SetAsync(
                $"Abblix.Oidc.Server:Grant:{code}",
                grant,
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .Returns(Task.CompletedTask);

        // Both the read-only validation lookup (removeOnRetrieval: false) and the atomic claim
        // (removeOnRetrieval: true) go through GetAsync; return the grant for either.
        _storage
            .Setup(s => s.GetAsync<AuthorizedGrant>(
                $"Abblix.Oidc.Server:Grant:{code}",
                It.IsAny<bool>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .ReturnsAsync(grant);

        var generatedCode = await _service.GenerateAuthorizationCodeAsync(SingleIssuer.Tenant, grant, expiresIn);
        var authorizeResult = await _service.AuthorizeByCodeAsync(SingleIssuer.Tenant, generatedCode);
        var removeResult = await _service.RemoveAuthorizationCodeAsync(SingleIssuer.Tenant, generatedCode);

        Assert.Equal(code, generatedCode);
        Assert.True(authorizeResult.TryGetSuccess(out var retrievedGrant));
        Assert.Same(grant, retrievedGrant);
        Assert.True(removeResult.TryGetSuccess(out var claimedGrant));
        Assert.Same(grant, claimedGrant);
        _storage.Verify(
            s => s.GetAsync<AuthorizedGrant>(
                $"Abblix.Oidc.Server:Grant:{code}", true, It.IsAny<System.Threading.CancellationToken?>()),
            Times.Once);
    }

    [Fact]
    public async Task AuthorizeByCodeAsync_AfterRemoval_ShouldReturnError()
    {
        var code = "removed_code";

        _storage
            .Setup(s => s.GetAsync<AuthorizedGrant>(
                $"Abblix.Oidc.Server:Grant:{code}",
                false,
                It.IsAny<System.Threading.CancellationToken?>()))
            .ReturnsAsync((AuthorizedGrant?)null);

        var result = await _service.AuthorizeByCodeAsync(SingleIssuer.Tenant, code);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidGrant, error.Error);
    }

    [Fact]
    public async Task GenerateAuthorizationCodeAsync_DifferentCodes_ShouldUseDifferentKeys()
    {
        var grant = CreateGrant();
        var expiresIn = TimeSpan.FromMinutes(10);
        var keys = new System.Collections.Generic.List<string>();

        _codeGenerator
            .SetupSequence(g => g.GenerateAuthorizationCode())
            .Returns("code_1")
            .Returns("code_2");

        _storage
            .Setup(s => s.SetAsync(
                It.IsAny<string>(),
                It.IsAny<AuthorizedGrant>(),
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .Callback<string, AuthorizedGrant, StorageOptions, System.Threading.CancellationToken?>(
                (key, _, _, _) => keys.Add(key))
            .Returns(Task.CompletedTask);

        await _service.GenerateAuthorizationCodeAsync(SingleIssuer.Tenant, grant, expiresIn);
        await _service.GenerateAuthorizationCodeAsync(SingleIssuer.Tenant, grant, expiresIn);

        Assert.Equal(2, keys.Count);
        Assert.NotEqual(keys[0], keys[1]);
        Assert.Equal("Abblix.Oidc.Server:Grant:code_1", keys[0]);
        Assert.Equal("Abblix.Oidc.Server:Grant:code_2", keys[1]);
    }

    [Fact]
    public async Task GenerateAuthorizationCodeAsync_WithDifferentExpirations_ShouldStoreCorrectly()
    {
        var grant = CreateGrant();
        var shortExpiration = TimeSpan.FromMinutes(1);
        var longExpiration = TimeSpan.FromMinutes(30);
        var expirations = new System.Collections.Generic.List<TimeSpan?>();

        _codeGenerator
            .SetupSequence(g => g.GenerateAuthorizationCode())
            .Returns("code_1")
            .Returns("code_2");

        _storage
            .Setup(s => s.SetAsync(
                It.IsAny<string>(),
                It.IsAny<AuthorizedGrant>(),
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .Callback<string, AuthorizedGrant, StorageOptions, System.Threading.CancellationToken?>(
                (_, _, options, _) => expirations.Add(options.AbsoluteExpirationRelativeToNow))
            .Returns(Task.CompletedTask);

        await _service.GenerateAuthorizationCodeAsync(SingleIssuer.Tenant, grant, shortExpiration);
        await _service.GenerateAuthorizationCodeAsync(SingleIssuer.Tenant, grant, longExpiration);

        Assert.Equal(2, expirations.Count);
        Assert.Equal(shortExpiration, expirations[0]);
        Assert.Equal(longExpiration, expirations[1]);
    }
}
