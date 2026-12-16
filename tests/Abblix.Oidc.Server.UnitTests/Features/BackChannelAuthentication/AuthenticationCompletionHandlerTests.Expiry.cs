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
using Abblix.Oidc.Server.Features.BackChannelAuthentication;
using Abblix.Oidc.Server.Features.BackChannelAuthentication.AuthenticationNotifiers;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Time.Testing;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.BackChannelAuthentication;

// An expired request stays stored so a late poll gets expired_token, so presence alone must not make it
// answerable.
public partial class AuthenticationCompletionHandlerTests
{
    [Fact]
    public async Task CompleteAuthenticationAsync_WhenTheStoredRequestHasExpired_RefusesAndWritesNothing()
    {
        var expired = PendingRecordExpiringAt(ApprovedAt);
        _storage.Setup(s => s.TryGetAsync(TestTenant.Matched, AuthReqId)).ReturnsAsync(expired);

        await Assert.ThrowsAsync<InvalidOperationException>(
            () => CreatePollModeHandler().CompleteAuthenticationAsync(
                SingleIssuer.Tenant, AuthReqId, expired, PollClient(), _expiresIn));

        Assert.Equal(BackChannelAuthenticationStatus.Pending, expired.Status);
    }

    [Fact]
    public async Task DenyAuthenticationAsync_WhenTheStoredRequestHasExpired_RefusesAndWritesNothing()
    {
        var expired = PendingRecordExpiringAt(ApprovedAt);
        _storage.Setup(s => s.TryGetAsync(TestTenant.Matched, AuthReqId)).ReturnsAsync(expired);

        await Assert.ThrowsAsync<InvalidOperationException>(
            () => CreatePollModeHandler().DenyAuthenticationAsync(SingleIssuer.Tenant, AuthReqId, _expiresIn));

        Assert.Equal(BackChannelAuthenticationStatus.Pending, expired.Status);
    }

    // The record still reads Pending, so the log must say it expired rather than that it was not pending.
    [Fact]
    public async Task CompleteAuthenticationAsync_WhenTheStoredRequestHasExpired_LogsTheExpiry()
    {
        var expired = PendingRecordExpiringAt(ApprovedAt);
        _storage.Setup(s => s.TryGetAsync(TestTenant.Matched, AuthReqId)).ReturnsAsync(expired);

        var logger = new Mock<ILogger<PollModeCompletionHandler>>();
        // [LoggerMessage] gates each call on IsEnabled, which a loose mock answers false
        logger.Setup(l => l.IsEnabled(It.IsAny<LogLevel>())).Returns(true);
        var handler = new PollModeCompletionHandler(
            logger.Object, TestFingerprints.Instance, _storage.Object, PublicSubjects(),
            new FakeTimeProvider(ApprovedAt), null);

        await Assert.ThrowsAsync<InvalidOperationException>(
            () => handler.CompleteAuthenticationAsync(SingleIssuer.Tenant, AuthReqId, expired, PollClient(), _expiresIn));

        logger.Verify(
            l => l.Log(
                LogLevel.Information,
                It.Is<EventId>(id => id.Id == LogEvents.Device.AuthenticationCompletionHandler.ExpiredBeforeAnswered),
                It.IsAny<It.IsAnyType>(),
                null,
                It.IsAny<Func<It.IsAnyType, Exception?, string>>()),
            Times.Once);
        logger.Verify(
            l => l.Log(
                It.IsAny<LogLevel>(),
                It.Is<EventId>(id => id.Id == LogEvents.Device.AuthenticationCompletionHandler.NotPendingOnCompletion),
                It.IsAny<It.IsAnyType>(),
                It.IsAny<Exception?>(),
                It.IsAny<Func<It.IsAnyType, Exception?, string>>()),
            Times.Never);
    }

    // The token endpoint judges the record by its expiry, and the client was told expires_in,
    // so the host's copy must not move it.
    [Fact]
    public async Task CompleteAuthenticationAsync_KeepsTheStoredExpiryOverTheHostsCopy()
    {
        var expiresAt = ApprovedAt.AddMinutes(1);
        _storage.Setup(s => s.TryGetAsync(TestTenant.Matched, AuthReqId)).ReturnsAsync(PendingRecordExpiringAt(expiresAt));

        var hostsCopy = PendingRecordExpiringAt(ApprovedAt.AddHours(1));
        hostsCopy.Status = BackChannelAuthenticationStatus.Authenticated;
        _storage.Setup(s => s.UpdateAsync(TestTenant.Matched, AuthReqId, hostsCopy, _expiresIn)).Returns(Task.CompletedTask);

        await CreatePollModeHandler().CompleteAuthenticationAsync(
            SingleIssuer.Tenant, AuthReqId, hostsCopy, PollClient(), _expiresIn);

        _storage.Verify(
            s => s.UpdateAsync(
                TestTenant.Matched,
                AuthReqId,
                It.Is<BackChannelAuthenticationRequest>(written =>
                    written.ExpiresAt == expiresAt && written.Status == BackChannelAuthenticationStatus.Authenticated),
                _expiresIn),
            Times.Once);
    }

    private static BackChannelAuthenticationRequest PendingRecordExpiringAt(DateTimeOffset expiresAt)
        => new(
            new AuthorizedGrant(
                new AuthSession(UserId, "stored_session", DateTimeOffset.UnixEpoch, "test"),
                new AuthorizationContext(ClientId, [Scopes.OpenId], null)),
            expiresAt)
        {
            Status = BackChannelAuthenticationStatus.Pending,
        };
}
