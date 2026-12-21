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
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Token.Grants;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.BackChannelAuthentication.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Abblix.Oidc.Server.Features.Storages;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Moq;
using Xunit;
using BackChannelAuthenticationRequest = Abblix.Oidc.Server.Features.BackChannelAuthentication.BackChannelAuthenticationRequest;
using BackChannelAuthenticationStatus = Abblix.Oidc.Server.Features.BackChannelAuthentication.BackChannelAuthenticationStatus;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Token;

public partial class BackChannelAuthenticationGrantHandlerTests
{
    [Fact]
    public async Task LongPolling_StatusChangeDuringWait_ReturnsTokensImmediately()
    {
        var storage = new Mock<IBackChannelRequestStorage>(MockBehavior.Strict);
        var timeProvider = new FakeTimeProvider(_currentTime);

        var statusNotifier = new Mock<IBackChannelLongPollingService>(MockBehavior.Strict);

        var options = Options.Create(new OidcOptions
        {
            BackChannelAuthentication = new BackChannelAuthenticationOptions
            {
                UseLongPolling = true,
                LongPollingTimeout = TimeSpan.FromSeconds(30),
            }
        });

        var serviceProvider = CreateMockServiceProvider(storage.Object);

        var handler = new SpendingGrantHandler(new BackChannelAuthenticationGrantHandler(
            storage.Object,
            NewPollSchedule(),
            new EntityStorageKeyFactory(),
            timeProvider,
            options,
            serviceProvider,
            statusNotifier.Object));

        var clientInfo = new ClientInfo(ClientId)
        {
            BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Poll,
        };
        var tokenRequest = new TokenRequest { AuthenticationRequestId = AuthReqId };

        var expectedGrant = new AuthorizedGrant(
            new AuthSession(UserId, "session_123", _currentTime, "backchannel"),
            new AuthorizationContext(ClientId, [Scopes.OpenId], null));

        var pendingRequest = new BackChannelAuthenticationRequest(expectedGrant, TimeProvider.System.GetUtcNow().AddMinutes(5))
        {
            Status = BackChannelAuthenticationStatus.Pending
        };

        var authenticatedRequest = new BackChannelAuthenticationRequest(expectedGrant, TimeProvider.System.GetUtcNow().AddMinutes(5))
        {
            Status = BackChannelAuthenticationStatus.Authenticated
        };

        // Pending before the wait and on its re-read, authenticated after the notification: a completion already
        // landed would be answered without any wait.
        storage.SetupSequence(s => s.TryGetAsync(TestTenant.Matched, AuthReqId))
            .ReturnsAsync(pendingRequest)
            .ReturnsAsync(pendingRequest)
            .ReturnsAsync(authenticatedRequest);

        storage.Setup(s => s.UpdateAsync(TestTenant.Matched, It.IsAny<string>(), It.IsAny<BackChannelAuthenticationRequest>(), It.IsAny<TimeSpan>())).Returns(Task.CompletedTask);

        statusNotifier
            .Setup(n => n.WaitForStatusChangeAsync(
                AuthReqId,
                TimeSpan.FromSeconds(30),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(true);

        storage.Setup(s => s.TryRemoveAsync(TestTenant.Matched, AuthReqId)).ReturnsAsync(authenticatedRequest);

        var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.NotNull(grant);
        Assert.Equal(UserId, grant.AuthSession.Subject);

        statusNotifier.Verify(
            n => n.WaitForStatusChangeAsync(AuthReqId, TimeSpan.FromSeconds(30), It.IsAny<CancellationToken>()),
            Times.Once);

        storage.Verify(s => s.TryRemoveAsync(TestTenant.Matched, AuthReqId), Times.Once);
    }

    [Fact]
    public async Task LongPolling_TimeoutBeforeStatusChange_ReturnsAuthorizationPending()
    {
        var storage = new Mock<IBackChannelRequestStorage>(MockBehavior.Strict);
        var timeProvider = new FakeTimeProvider(_currentTime);

        var statusNotifier = new Mock<IBackChannelLongPollingService>(MockBehavior.Strict);

        var options = Options.Create(new OidcOptions
        {
            BackChannelAuthentication = new BackChannelAuthenticationOptions
            {
                UseLongPolling = true,
                LongPollingTimeout = TimeSpan.FromSeconds(30),
            }
        });

        var serviceProvider = CreateMockServiceProvider(storage.Object);

        var handler = new SpendingGrantHandler(new BackChannelAuthenticationGrantHandler(
            storage.Object,
            NewPollSchedule(),
            new EntityStorageKeyFactory(),
            timeProvider,
            options,
            serviceProvider,
            statusNotifier.Object));

        var clientInfo = new ClientInfo(ClientId) { BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Poll };
        var tokenRequest = new TokenRequest { AuthenticationRequestId = AuthReqId };

        var expectedGrant = new AuthorizedGrant(
            new AuthSession(UserId, "session_123", _currentTime, "backchannel"),
            new AuthorizationContext(ClientId, [Scopes.OpenId], null));

        var pendingRequest = new BackChannelAuthenticationRequest(expectedGrant, TimeProvider.System.GetUtcNow().AddMinutes(5))
        {
            Status = BackChannelAuthenticationStatus.Pending
        };

        storage.Setup(s => s.TryGetAsync(TestTenant.Matched, AuthReqId)).ReturnsAsync(pendingRequest);
        storage.Setup(s => s.UpdateAsync(TestTenant.Matched, It.IsAny<string>(), It.IsAny<BackChannelAuthenticationRequest>(), It.IsAny<TimeSpan>())).Returns(Task.CompletedTask);

        statusNotifier
            .Setup(n => n.WaitForStatusChangeAsync(
                AuthReqId,
                TimeSpan.FromSeconds(30),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(false);

        // A token of the caller's own, told apart from every other, so the wait can be shown to have received it.
        using var caller = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);

        var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), caller.Token);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.AuthorizationPending, error.Error);
        Assert.Contains("pending", error.ErrorDescription, StringComparison.OrdinalIgnoreCase);

        // The wait gets the caller's token: a client that stops waiting frees it instead of holding it out.
        statusNotifier.Verify(
            n => n.WaitForStatusChangeAsync(AuthReqId, It.IsAny<TimeSpan>(), caller.Token),
            Times.Once);
    }

    [Fact]
    public async Task ShortPolling_PendingRequest_ReturnsImmediately()
    {
        // The handler from the constructor has long polling off.
        var clientInfo = new ClientInfo(ClientId) { BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Poll };
        var tokenRequest = new TokenRequest { AuthenticationRequestId = AuthReqId };

        var expectedGrant = new AuthorizedGrant(
            new AuthSession(UserId, "session_123", _currentTime, "backchannel"),
            new AuthorizationContext(ClientId, [Scopes.OpenId], null));

        var pendingRequest = new BackChannelAuthenticationRequest(expectedGrant, TimeProvider.System.GetUtcNow().AddMinutes(5))
        {
            Status = BackChannelAuthenticationStatus.Pending
        };

        _storage.Setup(s => s.TryGetAsync(TestTenant.Matched, AuthReqId)).ReturnsAsync(pendingRequest);
        _storage.Setup(s => s.UpdateAsync(TestTenant.Matched, It.IsAny<string>(), It.IsAny<BackChannelAuthenticationRequest>(), It.IsAny<TimeSpan>())).Returns(Task.CompletedTask);

        var result = await _handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.AuthorizationPending, error.Error);

        // The pending arm reads the record again, so the number of reads is not what shows nothing was waited for.
    }

    [Fact]
    public async Task LongPolling_NullStatusNotifier_BehavesAsShortPolling()
    {
        var storage = new Mock<IBackChannelRequestStorage>(MockBehavior.Strict);
        var timeProvider = new FakeTimeProvider(_currentTime);

        var options = Options.Create(new OidcOptions
        {
            BackChannelAuthentication = new BackChannelAuthenticationOptions
            {
                UseLongPolling = true,
                LongPollingTimeout = TimeSpan.FromSeconds(30),
            }
        });

        var serviceProvider = CreateMockServiceProvider(storage.Object);

        var handler = new SpendingGrantHandler(new BackChannelAuthenticationGrantHandler(
            storage.Object,
            NewPollSchedule(),
            new EntityStorageKeyFactory(),
            timeProvider,
            options,
            serviceProvider));

        var clientInfo = new ClientInfo(ClientId) { BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Poll };
        var tokenRequest = new TokenRequest { AuthenticationRequestId = AuthReqId };

        var expectedGrant = new AuthorizedGrant(
            new AuthSession(UserId, "session_123", _currentTime, "backchannel"),
            new AuthorizationContext(ClientId, [Scopes.OpenId], null));

        var pendingRequest = new BackChannelAuthenticationRequest(expectedGrant, TimeProvider.System.GetUtcNow().AddMinutes(5))
        {
            Status = BackChannelAuthenticationStatus.Pending
        };

        storage.Setup(s => s.TryGetAsync(TestTenant.Matched, AuthReqId)).ReturnsAsync(pendingRequest);
        storage.Setup(s => s.UpdateAsync(TestTenant.Matched, It.IsAny<string>(), It.IsAny<BackChannelAuthenticationRequest>(), It.IsAny<TimeSpan>())).Returns(Task.CompletedTask);

        var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.AuthorizationPending, error.Error);
    }

    [Fact]
    public async Task LongPolling_UsesConfiguredTimeout()
    {
        var storage = new Mock<IBackChannelRequestStorage>(MockBehavior.Strict);
        var timeProvider = new FakeTimeProvider(_currentTime);

        var statusNotifier = new Mock<IBackChannelLongPollingService>(MockBehavior.Strict);

        var customTimeout = TimeSpan.FromSeconds(45);
        var options = Options.Create(new OidcOptions
        {
            BackChannelAuthentication = new BackChannelAuthenticationOptions
            {
                UseLongPolling = true,
                LongPollingTimeout = customTimeout,
            }
        });

        var serviceProvider = CreateMockServiceProvider(storage.Object);

        var handler = new SpendingGrantHandler(new BackChannelAuthenticationGrantHandler(
            storage.Object,
            NewPollSchedule(),
            new EntityStorageKeyFactory(),
            timeProvider,
            options,
            serviceProvider,
            statusNotifier.Object));

        var clientInfo = new ClientInfo(ClientId) { BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Poll };
        var tokenRequest = new TokenRequest { AuthenticationRequestId = AuthReqId };

        var expectedGrant = new AuthorizedGrant(
            new AuthSession(UserId, "session_123", _currentTime, "backchannel"),
            new AuthorizationContext(ClientId, [Scopes.OpenId], null));

        var pendingRequest = new BackChannelAuthenticationRequest(expectedGrant, TimeProvider.System.GetUtcNow().AddMinutes(5))
        {
            Status = BackChannelAuthenticationStatus.Pending
        };

        storage.Setup(s => s.TryGetAsync(TestTenant.Matched, AuthReqId)).ReturnsAsync(pendingRequest);
        storage.Setup(s => s.UpdateAsync(TestTenant.Matched, It.IsAny<string>(), It.IsAny<BackChannelAuthenticationRequest>(), It.IsAny<TimeSpan>())).Returns(Task.CompletedTask);

        statusNotifier
            .Setup(n => n.WaitForStatusChangeAsync(
                AuthReqId,
                customTimeout,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(false);

        await handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        statusNotifier.Verify(
            n => n.WaitForStatusChangeAsync(AuthReqId, customTimeout, It.IsAny<CancellationToken>()),
            Times.Once);
    }

    [Fact]
    public async Task PushModeClient_AttemptsToPoll_ReturnsUnauthorizedClientError()
    {
        var clientInfo = new ClientInfo(ClientId)
        {
            BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Push,
        };
        var tokenRequest = new TokenRequest { AuthenticationRequestId = AuthReqId };

        // No storage stub: the delivery mode alone refuses, whatever is stored.

        var result = await _handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.UnauthorizedClient, error.Error);
        Assert.Contains("push", error.ErrorDescription, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("must not poll", error.ErrorDescription, StringComparison.OrdinalIgnoreCase);

        // The stored grant is neither read nor consumed: a client that must not poll cannot reach it at all.
        _storage.Verify(s => s.TryGetAsync(It.IsAny<TenantDefinition>(), It.IsAny<string>()), Times.Never);
        _storage.Verify(s => s.TryRemoveAsync(It.IsAny<TenantDefinition>(), It.IsAny<string>()), Times.Never);
    }
}
