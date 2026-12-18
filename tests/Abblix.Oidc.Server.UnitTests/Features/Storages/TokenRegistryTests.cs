// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.Storages;
using Abblix.Oidc.Server.Features.Tokens.Revocation;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.Storages;

public class TokenRegistryTests
{
    private readonly Mock<IEntityStorage> _storage;
    private readonly Mock<IEntityStorageKeyFactory> _keyFactory;
    private readonly TokenRegistry _registry;

    public TokenRegistryTests()
    {
        _storage = new Mock<IEntityStorage>(MockBehavior.Strict);
        _keyFactory = new Mock<IEntityStorageKeyFactory>(MockBehavior.Strict);

        _keyFactory
            .Setup(kf => kf.JsonWebTokenStatusKey(TestTenant.Matched, It.IsAny<string>()))
            .Returns<TenantDefinition, string>((_, jwtId) => $"Abblix.Oidc.Server:JWT:{jwtId}");

        _registry = new TokenRegistry(_storage.Object, _keyFactory.Object);
    }

    private static string CreateExpectedKey(string jwtId) => $"Abblix.Oidc.Server:JWT:{jwtId}";

    [Fact]
    public async Task GetStatusAsync_WithExistingTokenUnknownStatus_ShouldReturnUnknown()
    {
        var jwtId = "test_jwt_123";
        var expectedStatus = JsonWebTokenStatus.Unknown;

        _storage
            .Setup(s => s.GetAsync<JsonWebTokenStatus>(
                CreateExpectedKey(jwtId),
                false,
                It.IsAny<System.Threading.CancellationToken?>()))
            .ReturnsAsync(expectedStatus);

        var result = await _registry.GetStatusAsync(SingleIssuer.Tenant, jwtId);

        Assert.Equal(expectedStatus, result);
    }

    [Fact]
    public async Task GetStatusAsync_WithExistingTokenUsedStatus_ShouldReturnUsed()
    {
        var jwtId = "used_jwt_456";
        var expectedStatus = JsonWebTokenStatus.Used;

        _storage
            .Setup(s => s.GetAsync<JsonWebTokenStatus>(
                CreateExpectedKey(jwtId),
                false,
                It.IsAny<System.Threading.CancellationToken?>()))
            .ReturnsAsync(expectedStatus);

        var result = await _registry.GetStatusAsync(SingleIssuer.Tenant, jwtId);

        Assert.Equal(expectedStatus, result);
    }

    [Fact]
    public async Task GetStatusAsync_WithExistingTokenRevokedStatus_ShouldReturnRevoked()
    {
        var jwtId = "revoked_jwt_789";
        var expectedStatus = JsonWebTokenStatus.Revoked;

        _storage
            .Setup(s => s.GetAsync<JsonWebTokenStatus>(
                CreateExpectedKey(jwtId),
                false,
                It.IsAny<System.Threading.CancellationToken?>()))
            .ReturnsAsync(expectedStatus);

        var result = await _registry.GetStatusAsync(SingleIssuer.Tenant, jwtId);

        Assert.Equal(expectedStatus, result);
    }

    [Fact]
    public async Task GetStatusAsync_WithNonExistentToken_ShouldReturnDefault()
    {
        var jwtId = "nonexistent_jwt";

        _storage
            .Setup(s => s.GetAsync<JsonWebTokenStatus>(
                CreateExpectedKey(jwtId),
                false,
                It.IsAny<System.Threading.CancellationToken?>()))
            .Returns(Task.FromResult(default(JsonWebTokenStatus)));

        var result = await _registry.GetStatusAsync(SingleIssuer.Tenant, jwtId);

        Assert.Equal(default(JsonWebTokenStatus), result);
        Assert.Equal(JsonWebTokenStatus.Unknown, result);
    }

    [Fact]
    public async Task GetStatusAsync_ShouldUseCorrectKeyFormat()
    {
        var jwtId = "format_test_jwt";
        var expectedKey = $"Abblix.Oidc.Server:JWT:{jwtId}";

        _storage
            .Setup(s => s.GetAsync<JsonWebTokenStatus>(
                expectedKey,
                false,
                It.IsAny<System.Threading.CancellationToken?>()))
            .ReturnsAsync(JsonWebTokenStatus.Unknown);

        await _registry.GetStatusAsync(SingleIssuer.Tenant, jwtId);

        _storage.Verify(
            s => s.GetAsync<JsonWebTokenStatus>(
                expectedKey,
                false,
                It.IsAny<System.Threading.CancellationToken?>()),
            Times.Once);
    }

    [Fact]
    public async Task GetStatusAsync_ShouldUseRemoveOnRetrievalFalse()
    {
        var jwtId = "retrieve_test_jwt";
        bool? capturedRemoveOnRetrieval = null;

        _storage
            .Setup(s => s.GetAsync<JsonWebTokenStatus>(
                It.IsAny<string>(),
                It.IsAny<bool>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .Callback<string, bool, System.Threading.CancellationToken?>(
                (_, remove, _) => capturedRemoveOnRetrieval = remove)
            .ReturnsAsync(JsonWebTokenStatus.Unknown);

        await _registry.GetStatusAsync(SingleIssuer.Tenant, jwtId);

        Assert.False(capturedRemoveOnRetrieval);
    }

    [Fact]
    public async Task GetStatusAsync_ShouldCallStorageGetAsyncOnce()
    {
        var jwtId = "single_call_jwt";

        _storage
            .Setup(s => s.GetAsync<JsonWebTokenStatus>(
                CreateExpectedKey(jwtId),
                false,
                It.IsAny<System.Threading.CancellationToken?>()))
            .ReturnsAsync(JsonWebTokenStatus.Unknown);

        await _registry.GetStatusAsync(SingleIssuer.Tenant, jwtId);

        _storage.Verify(
            s => s.GetAsync<JsonWebTokenStatus>(
                It.IsAny<string>(),
                false,
                It.IsAny<System.Threading.CancellationToken?>()),
            Times.Once);
    }

    [Fact]
    public async Task GetStatusAsync_DifferentJwtIds_ShouldMapToDifferentKeys()
    {
        var jwtId1 = "jwt_one";
        var jwtId2 = "jwt_two";

        _storage
            .Setup(s => s.GetAsync<JsonWebTokenStatus>(
                CreateExpectedKey(jwtId1),
                false,
                It.IsAny<System.Threading.CancellationToken?>()))
            .ReturnsAsync(JsonWebTokenStatus.Used);

        _storage
            .Setup(s => s.GetAsync<JsonWebTokenStatus>(
                CreateExpectedKey(jwtId2),
                false,
                It.IsAny<System.Threading.CancellationToken?>()))
            .ReturnsAsync(JsonWebTokenStatus.Revoked);

        var result1 = await _registry.GetStatusAsync(SingleIssuer.Tenant, jwtId1);
        var result2 = await _registry.GetStatusAsync(SingleIssuer.Tenant, jwtId2);

        Assert.NotEqual(CreateExpectedKey(jwtId1), CreateExpectedKey(jwtId2));
        Assert.Equal(JsonWebTokenStatus.Used, result1);
        Assert.Equal(JsonWebTokenStatus.Revoked, result2);
    }

    [Fact]
    public async Task GetStatusAsync_SameJwtId_ShouldReturnConsistentResults()
    {
        var jwtId = "consistent_jwt";
        var expectedStatus = JsonWebTokenStatus.Revoked;

        _storage
            .Setup(s => s.GetAsync<JsonWebTokenStatus>(
                CreateExpectedKey(jwtId),
                false,
                It.IsAny<System.Threading.CancellationToken?>()))
            .ReturnsAsync(expectedStatus);

        var result1 = await _registry.GetStatusAsync(SingleIssuer.Tenant, jwtId);
        var result2 = await _registry.GetStatusAsync(SingleIssuer.Tenant, jwtId);
        var result3 = await _registry.GetStatusAsync(SingleIssuer.Tenant, jwtId);

        Assert.Equal(expectedStatus, result1);
        Assert.Equal(expectedStatus, result2);
        Assert.Equal(expectedStatus, result3);
    }

    [Fact]
    public async Task SetStatusAsync_WithUnknownStatus_ShouldSetCorrectly()
    {
        var jwtId = "set_unknown_jwt";
        var status = JsonWebTokenStatus.Unknown;
        var expiresAt = TimeProvider.System.GetUtcNow().AddHours(1);

        _storage
            .Setup(s => s.SetAsync(
                CreateExpectedKey(jwtId),
                status,
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .Returns(Task.CompletedTask);

        await _registry.SetStatusAsync(SingleIssuer.Tenant, jwtId, status, expiresAt);

        _storage.Verify(
            s => s.SetAsync(
                CreateExpectedKey(jwtId),
                status,
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()),
            Times.Once);
    }

    [Fact]
    public async Task SetStatusAsync_WithUsedStatus_ShouldSetCorrectly()
    {
        var jwtId = "set_used_jwt";
        var status = JsonWebTokenStatus.Used;
        var expiresAt = TimeProvider.System.GetUtcNow().AddMinutes(10);

        _storage
            .Setup(s => s.SetAsync(
                CreateExpectedKey(jwtId),
                status,
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .Returns(Task.CompletedTask);

        await _registry.SetStatusAsync(SingleIssuer.Tenant, jwtId, status, expiresAt);

        _storage.Verify(
            s => s.SetAsync(
                CreateExpectedKey(jwtId),
                status,
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()),
            Times.Once);
    }

    [Fact]
    public async Task SetStatusAsync_WithRevokedStatus_ShouldSetCorrectly()
    {
        var jwtId = "set_revoked_jwt";
        var status = JsonWebTokenStatus.Revoked;
        var expiresAt = TimeProvider.System.GetUtcNow().AddDays(30);

        _storage
            .Setup(s => s.SetAsync(
                CreateExpectedKey(jwtId),
                status,
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .Returns(Task.CompletedTask);

        await _registry.SetStatusAsync(SingleIssuer.Tenant, jwtId, status, expiresAt);

        _storage.Verify(
            s => s.SetAsync(
                CreateExpectedKey(jwtId),
                status,
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()),
            Times.Once);
    }

    [Fact]
    public async Task SetStatusAsync_ShouldUseCorrectKeyFormat()
    {
        var jwtId = "key_format_jwt";
        var status = JsonWebTokenStatus.Used;
        var expiresAt = TimeProvider.System.GetUtcNow().AddHours(1);
        var expectedKey = $"Abblix.Oidc.Server:JWT:{jwtId}";

        _storage
            .Setup(s => s.SetAsync(
                expectedKey,
                status,
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .Returns(Task.CompletedTask);

        await _registry.SetStatusAsync(SingleIssuer.Tenant, jwtId, status, expiresAt);

        _storage.Verify(
            s => s.SetAsync(
                expectedKey,
                status,
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()),
            Times.Once);
    }

    [Fact]
    public async Task SetStatusAsync_ShouldSetAbsoluteExpiration()
    {
        var jwtId = "absolute_exp_jwt";
        var status = JsonWebTokenStatus.Revoked;
        var expiresAt = new DateTimeOffset(2025, 12, 31, 23, 59, 59, TimeSpan.Zero);
        StorageOptions? capturedOptions = null;

        _storage
            .Setup(s => s.SetAsync(
                It.IsAny<string>(),
                It.IsAny<JsonWebTokenStatus>(),
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .Callback<string, JsonWebTokenStatus, StorageOptions, System.Threading.CancellationToken?>(
                (_, _, options, _) => capturedOptions = options)
            .Returns(Task.CompletedTask);

        await _registry.SetStatusAsync(SingleIssuer.Tenant, jwtId, status, expiresAt);

        Assert.NotNull(capturedOptions);
        Assert.Equal(expiresAt, capturedOptions.AbsoluteExpiration);
        Assert.Null(capturedOptions.AbsoluteExpirationRelativeToNow);
        Assert.Null(capturedOptions.SlidingExpiration);
    }

    [Fact]
    public async Task SetStatusAsync_ShouldCallStorageSetAsyncOnce()
    {
        var jwtId = "single_set_jwt";
        var status = JsonWebTokenStatus.Used;
        var expiresAt = TimeProvider.System.GetUtcNow().AddMinutes(5);

        _storage
            .Setup(s => s.SetAsync(
                It.IsAny<string>(),
                It.IsAny<JsonWebTokenStatus>(),
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .Returns(Task.CompletedTask);

        await _registry.SetStatusAsync(SingleIssuer.Tenant, jwtId, status, expiresAt);

        _storage.Verify(
            s => s.SetAsync(
                It.IsAny<string>(),
                It.IsAny<JsonWebTokenStatus>(),
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()),
            Times.Once);
    }

    [Fact]
    public async Task SetStatusAsync_ShouldStoreCorrectStatusObject()
    {
        var jwtId = "store_status_jwt";
        var expectedStatus = JsonWebTokenStatus.Revoked;
        var expiresAt = TimeProvider.System.GetUtcNow().AddHours(2);
        JsonWebTokenStatus? capturedStatus = null;

        _storage
            .Setup(s => s.SetAsync(
                It.IsAny<string>(),
                It.IsAny<JsonWebTokenStatus>(),
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .Callback<string, JsonWebTokenStatus, StorageOptions, System.Threading.CancellationToken?>(
                (_, status, _, _) => capturedStatus = status)
            .Returns(Task.CompletedTask);

        await _registry.SetStatusAsync(SingleIssuer.Tenant, jwtId, expectedStatus, expiresAt);

        Assert.Equal(expectedStatus, capturedStatus);
    }

    [Fact]
    public async Task SetStatusAsync_DifferentJwtIds_ShouldUseDifferentKeys()
    {
        var jwtId1 = "jwt_alpha";
        var jwtId2 = "jwt_beta";
        var status = JsonWebTokenStatus.Used;
        var expiresAt = TimeProvider.System.GetUtcNow().AddMinutes(10);

        _storage
            .Setup(s => s.SetAsync(
                CreateExpectedKey(jwtId1),
                status,
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .Returns(Task.CompletedTask);

        _storage
            .Setup(s => s.SetAsync(
                CreateExpectedKey(jwtId2),
                status,
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .Returns(Task.CompletedTask);

        await _registry.SetStatusAsync(SingleIssuer.Tenant, jwtId1, status, expiresAt);
        await _registry.SetStatusAsync(SingleIssuer.Tenant, jwtId2, status, expiresAt);

        Assert.NotEqual(CreateExpectedKey(jwtId1), CreateExpectedKey(jwtId2));
        _storage.Verify(
            s => s.SetAsync(
                CreateExpectedKey(jwtId1),
                status,
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()),
            Times.Once);
        _storage.Verify(
            s => s.SetAsync(
                CreateExpectedKey(jwtId2),
                status,
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()),
            Times.Once);
    }

    [Fact]
    public async Task SetStatusAsync_SameJwtId_CanBeUpdatedMultipleTimes()
    {
        var jwtId = "update_jwt";
        var expiresAt = TimeProvider.System.GetUtcNow().AddHours(1);

        _storage
            .Setup(s => s.SetAsync(
                CreateExpectedKey(jwtId),
                It.IsAny<JsonWebTokenStatus>(),
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .Returns(Task.CompletedTask);

        await _registry.SetStatusAsync(SingleIssuer.Tenant, jwtId, JsonWebTokenStatus.Unknown, expiresAt);
        await _registry.SetStatusAsync(SingleIssuer.Tenant, jwtId, JsonWebTokenStatus.Used, expiresAt);
        await _registry.SetStatusAsync(SingleIssuer.Tenant, jwtId, JsonWebTokenStatus.Revoked, expiresAt);

        _storage.Verify(
            s => s.SetAsync(
                CreateExpectedKey(jwtId),
                It.IsAny<JsonWebTokenStatus>(),
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()),
            Times.Exactly(3));
    }

    [Fact]
    public async Task SetStatusAsync_DifferentExpirationTimes_ShouldStoreCorrectly()
    {
        var jwtId1 = "short_exp_jwt";
        var jwtId2 = "long_exp_jwt";
        var status = JsonWebTokenStatus.Revoked;
        var shortExpiration = TimeProvider.System.GetUtcNow().AddMinutes(5);
        var longExpiration = TimeProvider.System.GetUtcNow().AddDays(30);
        var expirations = new System.Collections.Generic.List<DateTimeOffset?>();

        _storage
            .Setup(s => s.SetAsync(
                It.IsAny<string>(),
                It.IsAny<JsonWebTokenStatus>(),
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .Callback<string, JsonWebTokenStatus, StorageOptions, System.Threading.CancellationToken?>(
                (_, _, options, _) => expirations.Add(options.AbsoluteExpiration))
            .Returns(Task.CompletedTask);

        await _registry.SetStatusAsync(SingleIssuer.Tenant, jwtId1, status, shortExpiration);
        await _registry.SetStatusAsync(SingleIssuer.Tenant, jwtId2, status, longExpiration);

        Assert.Equal(2, expirations.Count);
        Assert.Equal(shortExpiration, expirations[0]);
        Assert.Equal(longExpiration, expirations[1]);
    }

    [Fact]
    public async Task Integration_SetThenGet_UnknownStatus_ShouldReturnSameStatus()
    {
        var jwtId = "integration_unknown_jwt";
        var status = JsonWebTokenStatus.Unknown;
        var expiresAt = TimeProvider.System.GetUtcNow().AddHours(1);

        _storage
            .Setup(s => s.SetAsync(
                CreateExpectedKey(jwtId),
                status,
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .Returns(Task.CompletedTask);

        _storage
            .Setup(s => s.GetAsync<JsonWebTokenStatus>(
                CreateExpectedKey(jwtId),
                false,
                It.IsAny<System.Threading.CancellationToken?>()))
            .ReturnsAsync(status);

        await _registry.SetStatusAsync(SingleIssuer.Tenant, jwtId, status, expiresAt);
        var result = await _registry.GetStatusAsync(SingleIssuer.Tenant, jwtId);

        Assert.Equal(status, result);
    }

    [Fact]
    public async Task Integration_SetThenGet_UsedStatus_ShouldReturnSameStatus()
    {
        var jwtId = "integration_used_jwt";
        var status = JsonWebTokenStatus.Used;
        var expiresAt = TimeProvider.System.GetUtcNow().AddMinutes(15);

        _storage
            .Setup(s => s.SetAsync(
                CreateExpectedKey(jwtId),
                status,
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .Returns(Task.CompletedTask);

        _storage
            .Setup(s => s.GetAsync<JsonWebTokenStatus>(
                CreateExpectedKey(jwtId),
                false,
                It.IsAny<System.Threading.CancellationToken?>()))
            .ReturnsAsync(status);

        await _registry.SetStatusAsync(SingleIssuer.Tenant, jwtId, status, expiresAt);
        var result = await _registry.GetStatusAsync(SingleIssuer.Tenant, jwtId);

        Assert.Equal(status, result);
    }

    [Fact]
    public async Task Integration_SetThenGet_RevokedStatus_ShouldReturnSameStatus()
    {
        var jwtId = "integration_revoked_jwt";
        var status = JsonWebTokenStatus.Revoked;
        var expiresAt = TimeProvider.System.GetUtcNow().AddDays(7);

        _storage
            .Setup(s => s.SetAsync(
                CreateExpectedKey(jwtId),
                status,
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .Returns(Task.CompletedTask);

        _storage
            .Setup(s => s.GetAsync<JsonWebTokenStatus>(
                CreateExpectedKey(jwtId),
                false,
                It.IsAny<System.Threading.CancellationToken?>()))
            .ReturnsAsync(status);

        await _registry.SetStatusAsync(SingleIssuer.Tenant, jwtId, status, expiresAt);
        var result = await _registry.GetStatusAsync(SingleIssuer.Tenant, jwtId);

        Assert.Equal(status, result);
    }

    [Fact]
    public async Task Integration_SetUsedThenRevoked_ShouldOverwriteStatus()
    {
        var jwtId = "overwrite_jwt";
        var usedStatus = JsonWebTokenStatus.Used;
        var revokedStatus = JsonWebTokenStatus.Revoked;
        var expiresAt = TimeProvider.System.GetUtcNow().AddHours(2);

        _storage
            .Setup(s => s.SetAsync(
                CreateExpectedKey(jwtId),
                It.IsAny<JsonWebTokenStatus>(),
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .Returns(Task.CompletedTask);

        _storage
            .Setup(s => s.GetAsync<JsonWebTokenStatus>(
                CreateExpectedKey(jwtId),
                false,
                It.IsAny<System.Threading.CancellationToken?>()))
            .ReturnsAsync(revokedStatus);

        await _registry.SetStatusAsync(SingleIssuer.Tenant, jwtId, usedStatus, expiresAt);
        await _registry.SetStatusAsync(SingleIssuer.Tenant, jwtId, revokedStatus, expiresAt);
        var result = await _registry.GetStatusAsync(SingleIssuer.Tenant, jwtId);

        Assert.Equal(revokedStatus, result);
    }

    [Fact]
    public async Task Integration_SetWithEarlyExpiration_ShouldWorkCorrectly()
    {
        var jwtId = "early_exp_jwt";
        var status = JsonWebTokenStatus.Used;
        var expiresAt = TimeProvider.System.GetUtcNow().AddSeconds(30);
        DateTimeOffset? capturedExpiration = null;

        _storage
            .Setup(s => s.SetAsync(
                It.IsAny<string>(),
                It.IsAny<JsonWebTokenStatus>(),
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .Callback<string, JsonWebTokenStatus, StorageOptions, System.Threading.CancellationToken?>(
                (_, _, options, _) => capturedExpiration = options.AbsoluteExpiration)
            .Returns(Task.CompletedTask);

        await _registry.SetStatusAsync(SingleIssuer.Tenant, jwtId, status, expiresAt);

        Assert.Equal(expiresAt, capturedExpiration);
    }

    [Fact]
    public async Task Integration_SetWithLateExpiration_ShouldWorkCorrectly()
    {
        var jwtId = "late_exp_jwt";
        var status = JsonWebTokenStatus.Revoked;
        var expiresAt = TimeProvider.System.GetUtcNow().AddYears(1);
        DateTimeOffset? capturedExpiration = null;

        _storage
            .Setup(s => s.SetAsync(
                It.IsAny<string>(),
                It.IsAny<JsonWebTokenStatus>(),
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .Callback<string, JsonWebTokenStatus, StorageOptions, System.Threading.CancellationToken?>(
                (_, _, options, _) => capturedExpiration = options.AbsoluteExpiration)
            .Returns(Task.CompletedTask);

        await _registry.SetStatusAsync(SingleIssuer.Tenant, jwtId, status, expiresAt);

        Assert.Equal(expiresAt, capturedExpiration);
    }

    [Fact]
    public async Task Integration_MultipleDifferentTokens_ShouldTrackIndependently()
    {
        var jwt1 = "multi_jwt_1";
        var jwt2 = "multi_jwt_2";
        var jwt3 = "multi_jwt_3";
        var expiresAt = TimeProvider.System.GetUtcNow().AddHours(1);

        _storage
            .Setup(s => s.SetAsync(
                CreateExpectedKey(jwt1),
                JsonWebTokenStatus.Unknown,
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .Returns(Task.CompletedTask);

        _storage
            .Setup(s => s.SetAsync(
                CreateExpectedKey(jwt2),
                JsonWebTokenStatus.Used,
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .Returns(Task.CompletedTask);

        _storage
            .Setup(s => s.SetAsync(
                CreateExpectedKey(jwt3),
                JsonWebTokenStatus.Revoked,
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .Returns(Task.CompletedTask);

        _storage
            .Setup(s => s.GetAsync<JsonWebTokenStatus>(
                CreateExpectedKey(jwt1),
                false,
                It.IsAny<System.Threading.CancellationToken?>()))
            .ReturnsAsync(JsonWebTokenStatus.Unknown);

        _storage
            .Setup(s => s.GetAsync<JsonWebTokenStatus>(
                CreateExpectedKey(jwt2),
                false,
                It.IsAny<System.Threading.CancellationToken?>()))
            .ReturnsAsync(JsonWebTokenStatus.Used);

        _storage
            .Setup(s => s.GetAsync<JsonWebTokenStatus>(
                CreateExpectedKey(jwt3),
                false,
                It.IsAny<System.Threading.CancellationToken?>()))
            .ReturnsAsync(JsonWebTokenStatus.Revoked);

        await _registry.SetStatusAsync(SingleIssuer.Tenant, jwt1, JsonWebTokenStatus.Unknown, expiresAt);
        await _registry.SetStatusAsync(SingleIssuer.Tenant, jwt2, JsonWebTokenStatus.Used, expiresAt);
        await _registry.SetStatusAsync(SingleIssuer.Tenant, jwt3, JsonWebTokenStatus.Revoked, expiresAt);

        var result1 = await _registry.GetStatusAsync(SingleIssuer.Tenant, jwt1);
        var result2 = await _registry.GetStatusAsync(SingleIssuer.Tenant, jwt2);
        var result3 = await _registry.GetStatusAsync(SingleIssuer.Tenant, jwt3);

        Assert.Equal(JsonWebTokenStatus.Unknown, result1);
        Assert.Equal(JsonWebTokenStatus.Used, result2);
        Assert.Equal(JsonWebTokenStatus.Revoked, result3);
    }

    [Fact]
    public async Task Integration_UpdateExistingStatus_ShouldChangeToDifferentValue()
    {
        var jwtId = "status_transition_jwt";
        var expiresAt = TimeProvider.System.GetUtcNow().AddHours(1);

        _storage
            .Setup(s => s.SetAsync(
                CreateExpectedKey(jwtId),
                It.IsAny<JsonWebTokenStatus>(),
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .Returns(Task.CompletedTask);

        _storage
            .SetupSequence(s => s.GetAsync<JsonWebTokenStatus>(
                CreateExpectedKey(jwtId),
                false,
                It.IsAny<System.Threading.CancellationToken?>()))
            .ReturnsAsync(JsonWebTokenStatus.Unknown)
            .ReturnsAsync(JsonWebTokenStatus.Used);

        await _registry.SetStatusAsync(SingleIssuer.Tenant, jwtId, JsonWebTokenStatus.Unknown, expiresAt);
        var status1 = await _registry.GetStatusAsync(SingleIssuer.Tenant, jwtId);
        await _registry.SetStatusAsync(SingleIssuer.Tenant, jwtId, JsonWebTokenStatus.Used, expiresAt);
        var status2 = await _registry.GetStatusAsync(SingleIssuer.Tenant, jwtId);

        Assert.Equal(JsonWebTokenStatus.Unknown, status1);
        Assert.Equal(JsonWebTokenStatus.Used, status2);
    }

    [Fact]
    public async Task Integration_SetStatusTwiceSameToken_ShouldUseSameKey()
    {
        var jwtId = "same_key_jwt";
        var expiresAt = TimeProvider.System.GetUtcNow().AddHours(1);
        var keys = new System.Collections.Generic.List<string>();

        _storage
            .Setup(s => s.SetAsync(
                It.IsAny<string>(),
                It.IsAny<JsonWebTokenStatus>(),
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .Callback<string, JsonWebTokenStatus, StorageOptions, System.Threading.CancellationToken?>(
                (key, _, _, _) => keys.Add(key))
            .Returns(Task.CompletedTask);

        await _registry.SetStatusAsync(SingleIssuer.Tenant, jwtId, JsonWebTokenStatus.Used, expiresAt);
        await _registry.SetStatusAsync(SingleIssuer.Tenant, jwtId, JsonWebTokenStatus.Revoked, expiresAt);

        Assert.Equal(2, keys.Count);
        Assert.Equal(keys[0], keys[1]);
        Assert.Equal(CreateExpectedKey(jwtId), keys[0]);
    }

    [Fact]
    public async Task EdgeCase_EmptyJwtId_ShouldBeHandled()
    {
        var jwtId = string.Empty;
        var status = JsonWebTokenStatus.Unknown;
        var expiresAt = TimeProvider.System.GetUtcNow().AddHours(1);

        _storage
            .Setup(s => s.SetAsync(
                CreateExpectedKey(jwtId),
                status,
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .Returns(Task.CompletedTask);

        _storage
            .Setup(s => s.GetAsync<JsonWebTokenStatus>(
                CreateExpectedKey(jwtId),
                false,
                It.IsAny<System.Threading.CancellationToken?>()))
            .ReturnsAsync(status);

        await _registry.SetStatusAsync(SingleIssuer.Tenant, jwtId, status, expiresAt);
        var result = await _registry.GetStatusAsync(SingleIssuer.Tenant, jwtId);

        Assert.Equal(status, result);
        Assert.Equal("Abblix.Oidc.Server:JWT:", CreateExpectedKey(jwtId));
    }

    [Fact]
    public async Task EdgeCase_VeryLongJwtId_ShouldBeHandled()
    {
        var jwtId = new string('a', 1000);
        var status = JsonWebTokenStatus.Revoked;
        var expiresAt = TimeProvider.System.GetUtcNow().AddHours(1);

        _storage
            .Setup(s => s.SetAsync(
                CreateExpectedKey(jwtId),
                status,
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .Returns(Task.CompletedTask);

        _storage
            .Setup(s => s.GetAsync<JsonWebTokenStatus>(
                CreateExpectedKey(jwtId),
                false,
                It.IsAny<System.Threading.CancellationToken?>()))
            .ReturnsAsync(status);

        await _registry.SetStatusAsync(SingleIssuer.Tenant, jwtId, status, expiresAt);
        var result = await _registry.GetStatusAsync(SingleIssuer.Tenant, jwtId);

        Assert.Equal(status, result);
    }

    [Fact]
    public async Task EdgeCase_JwtIdWithSpecialCharacters_ShouldBeHandled()
    {
        var jwtId = "jwt-id_with.special:chars@2025!#$%";
        var status = JsonWebTokenStatus.Used;
        var expiresAt = TimeProvider.System.GetUtcNow().AddHours(1);

        _storage
            .Setup(s => s.SetAsync(
                CreateExpectedKey(jwtId),
                status,
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .Returns(Task.CompletedTask);

        _storage
            .Setup(s => s.GetAsync<JsonWebTokenStatus>(
                CreateExpectedKey(jwtId),
                false,
                It.IsAny<System.Threading.CancellationToken?>()))
            .ReturnsAsync(status);

        await _registry.SetStatusAsync(SingleIssuer.Tenant, jwtId, status, expiresAt);
        var result = await _registry.GetStatusAsync(SingleIssuer.Tenant, jwtId);

        Assert.Equal(status, result);
    }

    [Fact]
    public async Task EdgeCase_ExpirationInPast_ShouldBeHandled()
    {
        var jwtId = "past_exp_jwt";
        var status = JsonWebTokenStatus.Used;
        var expiresAt = TimeProvider.System.GetUtcNow().AddHours(-1);
        DateTimeOffset? capturedExpiration = null;

        _storage
            .Setup(s => s.SetAsync(
                It.IsAny<string>(),
                It.IsAny<JsonWebTokenStatus>(),
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .Callback<string, JsonWebTokenStatus, StorageOptions, System.Threading.CancellationToken?>(
                (_, _, options, _) => capturedExpiration = options.AbsoluteExpiration)
            .Returns(Task.CompletedTask);

        await _registry.SetStatusAsync(SingleIssuer.Tenant, jwtId, status, expiresAt);

        Assert.Equal(expiresAt, capturedExpiration);
    }

    [Fact]
    public async Task EdgeCase_ExpirationFarInFuture_ShouldBeHandled()
    {
        var jwtId = "far_future_exp_jwt";
        var status = JsonWebTokenStatus.Revoked;
        var expiresAt = new DateTimeOffset(2099, 12, 31, 23, 59, 59, TimeSpan.Zero);
        DateTimeOffset? capturedExpiration = null;

        _storage
            .Setup(s => s.SetAsync(
                It.IsAny<string>(),
                It.IsAny<JsonWebTokenStatus>(),
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .Callback<string, JsonWebTokenStatus, StorageOptions, System.Threading.CancellationToken?>(
                (_, _, options, _) => capturedExpiration = options.AbsoluteExpiration)
            .Returns(Task.CompletedTask);

        await _registry.SetStatusAsync(SingleIssuer.Tenant, jwtId, status, expiresAt);

        Assert.Equal(expiresAt, capturedExpiration);
    }

    [Fact]
    public async Task EdgeCase_MultipleSequentialGets_ShouldNotChangeStatus()
    {
        var jwtId = "multiple_get_jwt";
        var status = JsonWebTokenStatus.Revoked;

        _storage
            .Setup(s => s.GetAsync<JsonWebTokenStatus>(
                CreateExpectedKey(jwtId),
                false,
                It.IsAny<System.Threading.CancellationToken?>()))
            .ReturnsAsync(status);

        var result1 = await _registry.GetStatusAsync(SingleIssuer.Tenant, jwtId);
        var result2 = await _registry.GetStatusAsync(SingleIssuer.Tenant, jwtId);
        var result3 = await _registry.GetStatusAsync(SingleIssuer.Tenant, jwtId);

        Assert.Equal(status, result1);
        Assert.Equal(status, result2);
        Assert.Equal(status, result3);
        _storage.Verify(
            s => s.GetAsync<JsonWebTokenStatus>(
                CreateExpectedKey(jwtId),
                false,
                It.IsAny<System.Threading.CancellationToken?>()),
            Times.Exactly(3));
    }

    [Fact]
    public async Task EdgeCase_VerifyStorageOptionsStructure_ShouldBeCorrect()
    {
        var jwtId = "options_structure_jwt";
        var status = JsonWebTokenStatus.Used;
        var expiresAt = TimeProvider.System.GetUtcNow().AddHours(3);
        StorageOptions? capturedOptions = null;

        _storage
            .Setup(s => s.SetAsync(
                It.IsAny<string>(),
                It.IsAny<JsonWebTokenStatus>(),
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .Callback<string, JsonWebTokenStatus, StorageOptions, System.Threading.CancellationToken?>(
                (_, _, options, _) => capturedOptions = options)
            .Returns(Task.CompletedTask);

        await _registry.SetStatusAsync(SingleIssuer.Tenant, jwtId, status, expiresAt);

        Assert.NotNull(capturedOptions);
        Assert.NotNull(capturedOptions.AbsoluteExpiration);
        Assert.Null(capturedOptions.AbsoluteExpirationRelativeToNow);
        Assert.Null(capturedOptions.SlidingExpiration);
    }

    [Fact]
    public async Task EdgeCase_KeyFormatConsistency_BetweenSetAndGet()
    {
        var jwtId = "key_consistency_jwt";
        var status = JsonWebTokenStatus.Revoked;
        var expiresAt = TimeProvider.System.GetUtcNow().AddHours(1);
        string? setKey = null;
        string? getKey = null;

        _storage
            .Setup(s => s.SetAsync(
                It.IsAny<string>(),
                It.IsAny<JsonWebTokenStatus>(),
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .Callback<string, JsonWebTokenStatus, StorageOptions, System.Threading.CancellationToken?>(
                (key, _, _, _) => setKey = key)
            .Returns(Task.CompletedTask);

        _storage
            .Setup(s => s.GetAsync<JsonWebTokenStatus>(
                It.IsAny<string>(),
                false,
                It.IsAny<System.Threading.CancellationToken?>()))
            .Callback<string, bool, System.Threading.CancellationToken?>(
                (key, _, _) => getKey = key)
            .ReturnsAsync(status);

        await _registry.SetStatusAsync(SingleIssuer.Tenant, jwtId, status, expiresAt);
        await _registry.GetStatusAsync(SingleIssuer.Tenant, jwtId);

        Assert.NotNull(setKey);
        Assert.NotNull(getKey);
        Assert.Equal(setKey, getKey);
        Assert.Equal(CreateExpectedKey(jwtId), setKey);
    }

    [Fact]
    public async Task EdgeCase_ConcurrentOperationsOnDifferentTokens_ShouldWorkCorrectly()
    {
        var jwt1 = "concurrent_jwt_1";
        var jwt2 = "concurrent_jwt_2";
        var jwt3 = "concurrent_jwt_3";
        var expiresAt = TimeProvider.System.GetUtcNow().AddHours(1);

        _storage
            .Setup(s => s.SetAsync(
                It.IsAny<string>(),
                It.IsAny<JsonWebTokenStatus>(),
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .Returns(Task.CompletedTask);

        _storage
            .Setup(s => s.GetAsync<JsonWebTokenStatus>(
                CreateExpectedKey(jwt1),
                false,
                It.IsAny<System.Threading.CancellationToken?>()))
            .ReturnsAsync(JsonWebTokenStatus.Unknown);

        _storage
            .Setup(s => s.GetAsync<JsonWebTokenStatus>(
                CreateExpectedKey(jwt2),
                false,
                It.IsAny<System.Threading.CancellationToken?>()))
            .ReturnsAsync(JsonWebTokenStatus.Used);

        _storage
            .Setup(s => s.GetAsync<JsonWebTokenStatus>(
                CreateExpectedKey(jwt3),
                false,
                It.IsAny<System.Threading.CancellationToken?>()))
            .ReturnsAsync(JsonWebTokenStatus.Revoked);

        var setTask1 = _registry.SetStatusAsync(SingleIssuer.Tenant, jwt1, JsonWebTokenStatus.Unknown, expiresAt);
        var setTask2 = _registry.SetStatusAsync(SingleIssuer.Tenant, jwt2, JsonWebTokenStatus.Used, expiresAt);
        var setTask3 = _registry.SetStatusAsync(SingleIssuer.Tenant, jwt3, JsonWebTokenStatus.Revoked, expiresAt);
        await Task.WhenAll(setTask1, setTask2, setTask3);

        var getTask1 = _registry.GetStatusAsync(SingleIssuer.Tenant, jwt1);
        var getTask2 = _registry.GetStatusAsync(SingleIssuer.Tenant, jwt2);
        var getTask3 = _registry.GetStatusAsync(SingleIssuer.Tenant, jwt3);
        await Task.WhenAll(getTask1, getTask2, getTask3);

        Assert.Equal(JsonWebTokenStatus.Unknown, await getTask1);
        Assert.Equal(JsonWebTokenStatus.Used, await getTask2);
        Assert.Equal(JsonWebTokenStatus.Revoked, await getTask3);
    }

    [Fact]
    public async Task EdgeCase_StatusRetrievalAfterSetting_ShouldReturnCorrectValue()
    {
        var jwtId = "immediate_retrieval_jwt";
        var expectedStatus = JsonWebTokenStatus.Revoked;
        var expiresAt = TimeProvider.System.GetUtcNow().AddHours(2);

        _storage
            .Setup(s => s.SetAsync(
                CreateExpectedKey(jwtId),
                expectedStatus,
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .Returns(Task.CompletedTask);

        _storage
            .Setup(s => s.GetAsync<JsonWebTokenStatus>(
                CreateExpectedKey(jwtId),
                false,
                It.IsAny<System.Threading.CancellationToken?>()))
            .ReturnsAsync(expectedStatus);

        await _registry.SetStatusAsync(SingleIssuer.Tenant, jwtId, expectedStatus, expiresAt);
        var result = await _registry.GetStatusAsync(SingleIssuer.Tenant, jwtId);

        Assert.Equal(expectedStatus, result);
    }

    [Fact]
    public async Task EdgeCase_ExpirationDateTimePrecision_ShouldBePreserved()
    {
        var jwtId = "precision_jwt";
        var status = JsonWebTokenStatus.Used;
        var expiresAt = new DateTimeOffset(2025, 6, 15, 14, 30, 45, 123, TimeSpan.FromHours(-5));
        DateTimeOffset? capturedExpiration = null;

        _storage
            .Setup(s => s.SetAsync(
                It.IsAny<string>(),
                It.IsAny<JsonWebTokenStatus>(),
                It.IsAny<StorageOptions>(),
                It.IsAny<System.Threading.CancellationToken?>()))
            .Callback<string, JsonWebTokenStatus, StorageOptions, System.Threading.CancellationToken?>(
                (_, _, options, _) => capturedExpiration = options.AbsoluteExpiration)
            .Returns(Task.CompletedTask);

        await _registry.SetStatusAsync(SingleIssuer.Tenant, jwtId, status, expiresAt);

        Assert.Equal(expiresAt, capturedExpiration);
        Assert.Equal(expiresAt.Offset, capturedExpiration!.Value.Offset);
        Assert.Equal(expiresAt.DateTime, capturedExpiration.Value.DateTime);
    }
}
