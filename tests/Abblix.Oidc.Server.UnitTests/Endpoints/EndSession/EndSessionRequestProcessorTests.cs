// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Collections.Generic;
using System.Threading.Tasks;
using System.Threading;
using System;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Endpoints.EndSession.Interfaces;
using Abblix.Oidc.Server.Endpoints.EndSession;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.LogoutNotification;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.Storages;
using Abblix.Oidc.Server.Features.Tokens.Revocation;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.EndSession;

public class EndSessionRequestProcessorTests
{
    private static readonly string Issuer = TestConstants.DefaultIssuer.OriginalString;

    private readonly Mock<ILogger<EndSessionRequestProcessor>> _logger;
    private readonly Mock<IAuthSessionService> _authSessionService;
    private readonly Mock<IClientInfoProvider> _clientInfoProvider;
    private readonly Mock<ILogoutNotifier> _logoutNotifier;
    private readonly Mock<ITokenRevoker> _tokenRevoker;
    private readonly RecordedSessionClients _sessionClients = new();
    private readonly OidcOptions _options;
    private readonly Mock<ILogoutConfirmationStore> _confirmationStore = new(MockBehavior.Strict);
    private readonly EndSessionRequestProcessor _processor;

    public EndSessionRequestProcessorTests()
    {
        _logger = new Mock<ILogger<EndSessionRequestProcessor>>();
        _authSessionService = new Mock<IAuthSessionService>(MockBehavior.Strict);
        _clientInfoProvider = new Mock<IClientInfoProvider>(MockBehavior.Strict);
        _logoutNotifier = new Mock<ILogoutNotifier>(MockBehavior.Strict);
        _tokenRevoker = new Mock<ITokenRevoker>(MockBehavior.Strict);
        _options = new OidcOptions();
        _processor = new EndSessionRequestProcessor(
            _logger.Object,
            _authSessionService.Object,
            new AuthSessionTerminator(
                _tokenRevoker.Object,
                new SessionLogoutNotifier(
                    NullLogger<SessionLogoutNotifier>.Instance,
                    _sessionClients,
                    _clientInfoProvider.Object,
                    _logoutNotifier.Object,
                    SingleIssuer.LicensedCatalog),
                Options.Create(_options)),
            _confirmationStore.Object);
    }

    private static EndSessionRequest CreateEndSessionRequest(
        Uri? postLogoutRedirectUri = null,
        string? state = null)
    {
        return new EndSessionRequest
        {
            PostLogoutRedirectUri = postLogoutRedirectUri ?? new Uri("https://client.example.com/logout"),
            State = state,
            IdTokenHint = "id_token_hint",
        };
    }

    private static ValidEndSessionRequest CreateValidEndSessionRequest(
        EndSessionRequest? request = null,
        ClientInfo? clientInfo = null)
    {
        request ??= CreateEndSessionRequest();
        clientInfo ??= new ClientInfo(TestConstants.DefaultClientId);
        return new ValidEndSessionRequest(request, clientInfo);
    }

    private AuthSession CreateAuthSession(
        string subject = "user_123",
        string sessionId = "session_123",
        params string[] clientIds)
    {
        foreach (var clientId in clientIds)
            _sessionClients.Record(sessionId, clientId);

        return new AuthSession(
            subject,
            sessionId,
            TimeProvider.System.GetUtcNow(),
            "local");
    }

    // Keyed by tenant, so a session of any other tenant has no clients on record
    private sealed class RecordedSessionClients : ISessionClientRegistry
    {
        private readonly Dictionary<string, List<string>> _clients = new(StringComparer.Ordinal);

        public void Record(string sessionId, string clientId)
        {
            var key = TenantKey.Of(SingleIssuer.Tenant, sessionId);
            if (!_clients.TryGetValue(key, out var clients))
                _clients[key] = clients = [];

            clients.Add(clientId);
        }

        public Task AddClientAsync(
            TenantDefinition tenant, string sessionId, string clientId, CancellationToken cancellationToken = default)
            => throw new InvalidOperationException("Ending a session never records a client.");

        public Task<IReadOnlyCollection<string>> GetClientsAsync(
            TenantDefinition tenant, string sessionId, CancellationToken cancellationToken = default)
            => Task.FromResult<IReadOnlyCollection<string>>(
                _clients.TryGetValue(TenantKey.Of(tenant, sessionId), out var clients) ? [..clients] : []);
    }

    [Fact]
    public async Task ProcessAsync_WithAuthenticatedSession_ShouldSignOutAndReturnSuccess()
    {
        // The revoker is left unset here, so logout must not reach it
        _options.RevokeSessionTokensOnLogout = false;

        var request = CreateValidEndSessionRequest();
        var authSession = CreateAuthSession();

        _authSessionService
            .Setup(s => s.AuthenticateAsync())
            .ReturnsAsync(authSession);

        _authSessionService
            .Setup(s => s.SignOutAsync())
            .Returns(Task.CompletedTask);


        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.True(result.TryGetSuccess(out var response));
        var success = Assert.IsType<EndSessionSuccess>(response);
        Assert.NotNull(success.PostLogoutRedirectUri);
        _authSessionService.Verify(s => s.AuthenticateAsync(), Times.Once);
        _authSessionService.Verify(s => s.SignOutAsync(), Times.Once);
    }

    // By default a refresh token from the browser session the user just closed stops working
    [Fact]
    public async Task ProcessAsync_ByDefault_RecordsASessionCutoff()
    {
        var request = CreateValidEndSessionRequest();
        var authSession = CreateAuthSession(sessionId: "session_abc");

        _authSessionService
            .Setup(s => s.AuthenticateAsync())
            .ReturnsAsync(authSession);

        _authSessionService
            .Setup(s => s.SignOutAsync())
            .Returns(Task.CompletedTask);


        _tokenRevoker
            .Setup(r => r.RevokeSessionAsync(TestTenant.Matched, "session_abc", null, It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.True(result.TryGetSuccess(out _));
        _tokenRevoker.Verify(
            r => r.RevokeSessionAsync(TestTenant.Matched, "session_abc", null, It.IsAny<CancellationToken>()), Times.Once);
    }

    // A native application staying signed in after the browser session ends relies on turning revocation off
    [Fact]
    public async Task ProcessAsync_WhenRevocationIsOff_DoesNotRevokeTheSessionTokens()
    {
        _options.RevokeSessionTokensOnLogout = false;

        var request = CreateValidEndSessionRequest();
        var authSession = CreateAuthSession();

        _authSessionService
            .Setup(s => s.AuthenticateAsync())
            .ReturnsAsync(authSession);

        _authSessionService
            .Setup(s => s.SignOutAsync())
            .Returns(Task.CompletedTask);


        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.True(result.TryGetSuccess(out _));
        _tokenRevoker.Verify(
            r => r.RevokeSessionAsync(
                TestTenant.Matched, It.IsAny<string>(), It.IsAny<DateTimeOffset?>(), It.IsAny<CancellationToken>()),
            Times.Never);
    }

    [Fact]
    public async Task ProcessAsync_WithoutAuthenticatedSession_ShouldReturnSuccessWithoutSignOut()
    {
        var request = CreateValidEndSessionRequest();

        _authSessionService
            .Setup(s => s.AuthenticateAsync())
            .ReturnsAsync((AuthSession?)null);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.True(result.TryGetSuccess(out var response));
        var success = Assert.IsType<EndSessionSuccess>(response);
        Assert.NotNull(success.PostLogoutRedirectUri);
        Assert.Empty(success.FrontChannelLogoutRequestUris);
        _authSessionService.Verify(s => s.AuthenticateAsync(), Times.Once);
        _authSessionService.Verify(s => s.SignOutAsync(), Times.Never);
    }

    [Fact]
    public async Task ProcessAsync_WithState_ShouldAppendStateToRedirectUri()
    {
        var state = "state_value_123";
        var redirectUri = new Uri("https://client.example.com/logout");
        var endSessionRequest = CreateEndSessionRequest(redirectUri, state);
        var request = CreateValidEndSessionRequest(endSessionRequest);

        _authSessionService
            .Setup(s => s.AuthenticateAsync())
            .ReturnsAsync((AuthSession?)null);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.True(result.TryGetSuccess(out var response));
        var success = Assert.IsType<EndSessionSuccess>(response);
        Assert.NotNull(success.PostLogoutRedirectUri);
        Assert.Contains("state=state_value_123", success.PostLogoutRedirectUri.Query);
    }

    [Fact]
    public async Task ProcessAsync_WithoutState_ShouldNotModifyRedirectUri()
    {
        var redirectUri = new Uri("https://client.example.com/logout");
        var endSessionRequest = CreateEndSessionRequest(redirectUri, state: null);
        var request = CreateValidEndSessionRequest(endSessionRequest);

        _authSessionService
            .Setup(s => s.AuthenticateAsync())
            .ReturnsAsync((AuthSession?)null);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.True(result.TryGetSuccess(out var response));
        var success = Assert.IsType<EndSessionSuccess>(response);
        Assert.NotNull(success.PostLogoutRedirectUri);
        Assert.Equal(redirectUri.ToString(), success.PostLogoutRedirectUri.ToString());
    }

    [Fact]
    public async Task ProcessAsync_WithAffectedClients_ShouldNotifyAllClients()
    {
        // The revoker is left unset here, so logout must not reach it
        _options.RevokeSessionTokensOnLogout = false;

        var request = CreateValidEndSessionRequest();
        var authSession = CreateAuthSession("user_123", "session_123", "client_1", "client_2");

        var client1 = new ClientInfo("client_1");
        var client2 = new ClientInfo("client_2");

        _authSessionService
            .Setup(s => s.AuthenticateAsync())
            .ReturnsAsync(authSession);

        _authSessionService
            .Setup(s => s.SignOutAsync())
            .Returns(Task.CompletedTask);


        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, "client_1"))
            .ReturnsAsync(client1);

        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, "client_2"))
            .ReturnsAsync(client2);

        _logoutNotifier
            .Setup(n => n.NotifyClientAsync(TestTenant.Matched, It.IsAny<ClientInfo>(), It.IsAny<LogoutContext>()))
            .Returns(Task.CompletedTask);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.True(result.TryGetSuccess(out _));
        _logoutNotifier.Verify(n => n.NotifyClientAsync(TestTenant.Matched, client1, It.IsAny<LogoutContext>()), Times.Once);
        _logoutNotifier.Verify(n => n.NotifyClientAsync(TestTenant.Matched, client2, It.IsAny<LogoutContext>()), Times.Once);
    }

    [Fact]
    public async Task ProcessAsync_WithNonExistentClient_ShouldSkipNotification()
    {
        // The revoker is left unset here, so logout must not reach it
        _options.RevokeSessionTokensOnLogout = false;

        var request = CreateValidEndSessionRequest();
        var authSession = CreateAuthSession("user_123", "session_123", "client_1", "client_missing");

        var client1 = new ClientInfo("client_1");

        _authSessionService
            .Setup(s => s.AuthenticateAsync())
            .ReturnsAsync(authSession);

        _authSessionService
            .Setup(s => s.SignOutAsync())
            .Returns(Task.CompletedTask);


        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, "client_1"))
            .ReturnsAsync(client1);

        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, "client_missing"))
            .ReturnsAsync(ClientAbsence.Unknown);

        _logoutNotifier
            .Setup(n => n.NotifyClientAsync(TestTenant.Matched, client1, It.IsAny<LogoutContext>()))
            .Returns(Task.CompletedTask);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.True(result.TryGetSuccess(out _));
        _logoutNotifier.Verify(n => n.NotifyClientAsync(TestTenant.Matched, client1, It.IsAny<LogoutContext>()), Times.Once);
        _logoutNotifier.Verify(
            n => n.NotifyClientAsync(TestTenant.Matched, It.Is<ClientInfo>(c => c.ClientId == "client_missing"), It.IsAny<LogoutContext>()),
            Times.Never);
    }

    [Fact]
    public async Task ProcessAsync_ShouldCreateLogoutContextWithSessionAndSubject()
    {
        // The revoker is left unset here, so logout must not reach it
        _options.RevokeSessionTokensOnLogout = false;

        var request = CreateValidEndSessionRequest();
        var authSession = CreateAuthSession("user_456", "session_789", "client_1");

        var client1 = new ClientInfo("client_1");
        LogoutContext? capturedContext = null;

        _authSessionService
            .Setup(s => s.AuthenticateAsync())
            .ReturnsAsync(authSession);

        _authSessionService
            .Setup(s => s.SignOutAsync())
            .Returns(Task.CompletedTask);


        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, "client_1"))
            .ReturnsAsync(client1);

        _logoutNotifier
            .Setup(n => n.NotifyClientAsync(TestTenant.Matched, It.IsAny<ClientInfo>(), It.IsAny<LogoutContext>()))
            .Callback<TenantDefinition, ClientInfo, LogoutContext>((_, _, context) => capturedContext = context)
            .Returns(Task.CompletedTask);

        await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.NotNull(capturedContext);
        Assert.Equal("session_789", capturedContext.SessionId);
        Assert.Equal("user_456", capturedContext.SubjectId);
        Assert.Equal(Issuer, capturedContext.Issuer);
    }

    [Fact]
    public async Task ProcessAsync_ShouldReturnFrontChannelLogoutUris()
    {
        // The revoker is left unset here, so logout must not reach it
        _options.RevokeSessionTokensOnLogout = false;

        var request = CreateValidEndSessionRequest();
        var authSession = CreateAuthSession("user_123", "session_123", "client_1");

        var client1 = new ClientInfo("client_1");

        _authSessionService
            .Setup(s => s.AuthenticateAsync())
            .ReturnsAsync(authSession);

        _authSessionService
            .Setup(s => s.SignOutAsync())
            .Returns(Task.CompletedTask);


        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, "client_1"))
            .ReturnsAsync(client1);

        _logoutNotifier
            .Setup(n => n.NotifyClientAsync(TestTenant.Matched, It.IsAny<ClientInfo>(), It.IsAny<LogoutContext>()))
            .Callback<TenantDefinition, ClientInfo, LogoutContext>((_, _, context) =>
            {
                context.FrontChannelLogoutRequestUris.Add(new Uri("https://client1.example.com/logout"));
            })
            .Returns(Task.CompletedTask);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.True(result.TryGetSuccess(out var response));
        var success = Assert.IsType<EndSessionSuccess>(response);
        Assert.Single(success.FrontChannelLogoutRequestUris);
        Assert.Equal("https://client1.example.com/logout", success.FrontChannelLogoutRequestUris[0].ToString());
    }

    [Fact]
    public async Task ProcessAsync_ShouldSignOutBeforeNotifyingClients()
    {
        // The revoker is left unset here, so logout must not reach it
        _options.RevokeSessionTokensOnLogout = false;

        var request = CreateValidEndSessionRequest();
        var authSession = CreateAuthSession("user_123", "session_123", "client_1");

        var client1 = new ClientInfo("client_1");
        var callOrder = new List<string>();

        _authSessionService
            .Setup(s => s.AuthenticateAsync())
            .ReturnsAsync(authSession);

        _authSessionService
            .Setup(s => s.SignOutAsync())
            .Callback(() => callOrder.Add("signout"))
            .Returns(Task.CompletedTask);


        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, "client_1"))
            .ReturnsAsync(client1);

        _logoutNotifier
            .Setup(n => n.NotifyClientAsync(TestTenant.Matched, It.IsAny<ClientInfo>(), It.IsAny<LogoutContext>()))
            .Callback(() => callOrder.Add("notify"))
            .Returns(Task.CompletedTask);

        await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.Equal(2, callOrder.Count);
        Assert.Equal("signout", callOrder[0]);
        Assert.Equal("notify", callOrder[1]);
    }

    [Fact]
    public async Task ProcessAsync_ShouldReturnPostLogoutRedirectUriFromRequest()
    {
        var redirectUri = new Uri("https://custom.example.com/logout-callback");
        var endSessionRequest = CreateEndSessionRequest(redirectUri);
        var request = CreateValidEndSessionRequest(endSessionRequest);

        _authSessionService
            .Setup(s => s.AuthenticateAsync())
            .ReturnsAsync((AuthSession?)null);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.True(result.TryGetSuccess(out var response));
        var success = Assert.IsType<EndSessionSuccess>(response);
        Assert.Equal(redirectUri.ToString(), success.PostLogoutRedirectUri!.ToString());
    }

    // Notification tasks are WaitingForActivation, not Running, so awaiting only running ones would leave the
    // back-channel POST detached and abandoned when the request scope is disposed
    [Fact]
    public async Task ProcessAsync_ShouldAwaitInFlightClientNotifications()
    {
        // The revoker is left unset here, so logout must not reach it
        _options.RevokeSessionTokensOnLogout = false;

        var request = CreateValidEndSessionRequest();
        var authSession = CreateAuthSession("user_123", "session_123", "client_1");
        var client1 = new ClientInfo("client_1");
        var notificationGate = new TaskCompletionSource();

        _authSessionService
            .Setup(s => s.AuthenticateAsync())
            .ReturnsAsync(authSession);

        _authSessionService
            .Setup(s => s.SignOutAsync())
            .Returns(Task.CompletedTask);


        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, "client_1"))
            .ReturnsAsync(client1);

        _logoutNotifier
            .Setup(n => n.NotifyClientAsync(TestTenant.Matched, It.IsAny<ClientInfo>(), It.IsAny<LogoutContext>()))
            .Returns(notificationGate.Task);

        var processTask = _processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.False(processTask.IsCompleted);

        notificationGate.SetResult();
        var result = await processTask;
        Assert.True(result.TryGetSuccess(out _));
    }

    [Fact]
    public async Task ProcessAsync_WhenClientNotificationThrows_StillCompletesLogout()
    {
        // The revoker is left unset here, so logout must not reach it
        _options.RevokeSessionTokensOnLogout = false;

        var request = CreateValidEndSessionRequest();
        var authSession = CreateAuthSession("user_123", "session_123", "client_1");
        var client1 = new ClientInfo("client_1");

        _authSessionService
            .Setup(s => s.AuthenticateAsync())
            .ReturnsAsync(authSession);

        _authSessionService
            .Setup(s => s.SignOutAsync())
            .Returns(Task.CompletedTask);


        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, "client_1"))
            .ReturnsAsync(client1);

        _logoutNotifier
            .Setup(n => n.NotifyClientAsync(TestTenant.Matched, It.IsAny<ClientInfo>(), It.IsAny<LogoutContext>()))
            .ThrowsAsync(new InvalidOperationException("client endpoint unreachable"));

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.True(result.TryGetSuccess(out _));
    }
}
