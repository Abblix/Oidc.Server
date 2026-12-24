// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Features.Tokens.Formatters;
using Abblix.Oidc.Server.Features.Tokens.Revocation;
using Microsoft.Extensions.Time.Testing;
using System;
using Abblix.Jwt;
using Abblix.Oidc.Server.Features.PairwiseIdentifiers;
using RequestedClaimDetails = Abblix.Oidc.Server.Model.RequestedClaimDetails;
using RequestedClaims = Abblix.Oidc.Server.Model.RequestedClaims;
using BackChannelPushErrorNotificationRequest = Abblix.Oidc.Server.Model.BackChannelPushErrorNotificationRequest;
using BackChannelPushNotificationRequest = Abblix.Oidc.Server.Model.BackChannelPushNotificationRequest;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.BackChannelAuthentication;
using Abblix.Oidc.Server.Features.BackChannelAuthentication.AuthenticationNotifiers;
using Abblix.Oidc.Server.Features.BackChannelAuthentication.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.RichAuthorizationRequests;
using Abblix.Oidc.Server.Features.Tokens;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Utils;
using Microsoft.Extensions.Logging;
using Moq;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Xunit;
using Abblix.Oidc.Server.Features.MultiTenancy;

namespace Abblix.Oidc.Server.UnitTests.Features.BackChannelAuthentication;

public partial class AuthenticationCompletionHandlerTests
{
    private const string AuthReqId = "auth_req_abc123";
    private const string ClientId = "ciba_client_123";
    private const string UserId = "user_456";
    private const string NotificationToken = "bearer_token_xyz";
    private readonly Uri _notificationEndpoint = new("https://client.example.com/ciba/notify");

    private readonly Mock<IBackChannelRequestStorage> _storage = new(MockBehavior.Strict);
    private readonly Mock<INotificationDeliveryService> _notificationService = new(MockBehavior.Strict);
    private readonly Mock<ITokenRequestProcessor> _tokenRequestProcessor = new(MockBehavior.Strict);
    private readonly TimeSpan _expiresIn = TimeSpan.FromMinutes(5);

    public AuthenticationCompletionHandlerTests()
    {
        // Every row completes a request the store holds as Pending, because that is what a record
        // awaiting an answer reads. A row about refusing a spent one overrides this.
        StoredRecordReads(BackChannelAuthenticationStatus.Pending);
    }

    // A distinct object from the one handed in: a guard reading the caller's Status would otherwise pass every row.
    private void StoredRecordReads(BackChannelAuthenticationStatus? status)
    {
        if (status is not { } present)
        {
            _storage.Setup(s => s.TryGetAsync(TestTenant.Matched, It.IsAny<string>()))
                .ReturnsAsync((BackChannelAuthenticationRequest?)null);
            return;
        }

        var stored = new BackChannelAuthenticationRequest(
            new AuthorizedGrant(
                new AuthSession(UserId, "stored_session", DateTimeOffset.UnixEpoch, "test"),
                new AuthorizationContext(ClientId, [Scopes.OpenId], null)),
            StillPendingUntil)
        {
            Status = present,
        };

        _storage.Setup(s => s.TryGetAsync(TestTenant.Matched, It.IsAny<string>())).ReturnsAsync(stored);
    }

    private static readonly DateTimeOffset ApprovedAt = new(2024, 1, 15, 11, 30, 0, TimeSpan.Zero);

    // Later than both clocks the handlers here read: ApprovedAt and the system one.
    private static DateTimeOffset StillPendingUntil => TimeProvider.System.GetUtcNow().AddHours(1);

    private PollModeCompletionHandler CreatePollModeHandler() =>
        new(Mock.Of<ILogger<PollModeCompletionHandler>>(), TestFingerprints.Instance, _storage.Object, PublicSubjects(),
            new FakeTimeProvider(ApprovedAt), null);

    private PingModeCompletionHandler CreatePingModeHandler() =>
        new(Mock.Of<ILogger<PingModeCompletionHandler>>(), TestFingerprints.Instance, _storage.Object, PublicSubjects(),
            _notificationService.Object, new FakeTimeProvider(ApprovedAt), null);

    private PushModeCompletionHandler CreatePushModeHandler(
        StubAuthorizationDetailsPolicy? policy = null,
        ILogger<PushModeCompletionHandler>? logger = null,
        IRevocationCutoffChecker? cutoffs = null) =>
        new(logger ?? Mock.Of<ILogger<PushModeCompletionHandler>>(), TestFingerprints.Instance, _storage.Object, PublicSubjects(),
            _notificationService.Object, _tokenRequestProcessor.Object,
            policy ?? StubAuthorizationDetailsPolicy.Accepting, new FakeTimeProvider(ApprovedAt),
            cutoffs ?? Cutoffs(sessionRefused: false, grantRefused: false));

    private static IRevocationCutoffChecker Cutoffs(bool sessionRefused, bool grantRefused)
    {
        var cutoffs = new Mock<IRevocationCutoffChecker>(MockBehavior.Strict);
        cutoffs.Setup(c => c.IsSessionRefusedAsync(TestTenant.Matched, It.IsAny<AuthSession>())).ReturnsAsync(sessionRefused);
        cutoffs.Setup(c => c.IsGrantRefusedAtItsClientAsync(TestTenant.Matched, It.IsAny<AuthorizedGrant>())).ReturnsAsync(grantRefused);
        return cutoffs.Object;
    }

    private static ISubjectTypeConverter PublicSubjects()
    {
        var converter = new Mock<ISubjectTypeConverter>(MockBehavior.Strict);
        converter
            .Setup(c => c.Convert(TestTenant.Matched, It.IsAny<string>(), It.IsAny<ClientInfo>()))
            .Returns((TenantDefinition _, string subject, ClientInfo _) => subject);

        return converter.Object;
    }

    [Fact]
    public async Task CompleteAuthenticationAsync_PingMode_UpdatesStorageAndSendsNotification()
    {
        var authSession = new AuthSession(UserId, "session_123", TimeProvider.System.GetUtcNow(), "backchannel");
        var context = new AuthorizationContext(ClientId, [Scopes.OpenId], null);
        var request = new BackChannelAuthenticationRequest(new AuthorizedGrant(authSession, context), TimeProvider.System.GetUtcNow().AddMinutes(5))
        {
            Status = BackChannelAuthenticationStatus.Pending,
            ClientNotificationEndpoint = _notificationEndpoint,
            ClientNotificationToken = NotificationToken,
        };
        StoredRecordIs(request);

        var clientInfo = new ClientInfo(ClientId)
        {
            BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Ping,
        };

        var callOrder = new List<string>();

        _storage.Setup(s => s.UpdateAsync(TestTenant.Matched, AuthReqId, request, _expiresIn))
            .Callback(() => callOrder.Add("update"))
            .Returns(Task.CompletedTask);

        _notificationService.Setup(n => n.SendAsync(_notificationEndpoint, NotificationToken, It.IsAny<IBackChannelNotificationRequest>(), BackchannelTokenDeliveryModes.Ping))
            .Callback(() => callOrder.Add("notify"))
            .ReturnsAsync(true);

        var handler = CreatePingModeHandler();

        await handler.CompleteAuthenticationAsync(SingleIssuer.Tenant, AuthReqId, request, clientInfo, _expiresIn);

        _storage.Verify(s => s.UpdateAsync(TestTenant.Matched, AuthReqId, request, _expiresIn), Times.Once);
        _notificationService.Verify(n => n.SendAsync(_notificationEndpoint, NotificationToken, It.IsAny<IBackChannelNotificationRequest>(), BackchannelTokenDeliveryModes.Ping), Times.Once);

        Assert.Equal(2, callOrder.Count);
        Assert.Equal("update", callOrder[0]);
        Assert.Equal("notify", callOrder[1]);
    }

    // A revocation at the client is measured against this moment. It is read as the write happens,
    // since a stamp set after the write would be missing from the stored record.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task CompleteAuthenticationAsync_StoresTheMomentTheEndUserApproved(bool hostSetIt)
    {
        var hostMoment = ApprovedAt.AddMinutes(-3);
        var authSession = new AuthSession(UserId, "session_123", ApprovedAt.AddHours(-1), "backchannel");
        var context = new AuthorizationContext(ClientId, [Scopes.OpenId], null);
        var request = new BackChannelAuthenticationRequest(
            new AuthorizedGrant(authSession, context) { AuthorizedAt = hostSetIt ? hostMoment : null },
            TimeProvider.System.GetUtcNow().AddMinutes(5));
        StoredRecordIs(request);

        DateTimeOffset? stored = null;
        _storage.Setup(s => s.UpdateAsync(TestTenant.Matched, AuthReqId, It.IsAny<BackChannelAuthenticationRequest>(), _expiresIn))
            .Callback((TenantDefinition _, string _, BackChannelAuthenticationRequest written, TimeSpan _) =>
                stored = written.AuthorizedGrant.AuthorizedAt)
            .Returns(Task.CompletedTask);

        await CreatePollModeHandler().CompleteAuthenticationAsync(
            SingleIssuer.Tenant,
            AuthReqId,
            request,
            new ClientInfo(ClientId) { BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Poll },
            _expiresIn);

        Assert.Equal(hostSetIt ? hostMoment : ApprovedAt, stored);
    }

    // A context the host builds from scratch does not carry this fact, so it comes from the stored record.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task CompleteAuthenticationAsync_KeepsWhetherTheClientNamedAScope_FromTheStoredRecord(
        bool clientNamedNoScope)
    {
        var authSession = new AuthSession(UserId, "session_123", ApprovedAt.AddHours(-1), "backchannel");
        StoredRecordIs(new BackChannelAuthenticationRequest(
            new AuthorizedGrant(
                authSession,
                new AuthorizationContext(ClientId, [Scopes.OpenId], null) { ClientNamedNoScope = clientNamedNoScope }),
            TimeProvider.System.GetUtcNow().AddMinutes(5)));
        var rebuiltByTheHost = new BackChannelAuthenticationRequest(
            new AuthorizedGrant(authSession, new AuthorizationContext(ClientId, [Scopes.OpenId], null)),
            TimeProvider.System.GetUtcNow().AddMinutes(5));

        BackChannelAuthenticationRequest? written = null;
        _storage.Setup(s => s.UpdateAsync(TestTenant.Matched, AuthReqId, It.IsAny<BackChannelAuthenticationRequest>(), _expiresIn))
            .Callback((TenantDefinition _, string _, BackChannelAuthenticationRequest request, TimeSpan _) => written = request)
            .Returns(Task.CompletedTask);

        await CreatePollModeHandler().CompleteAuthenticationAsync(
            SingleIssuer.Tenant,
            AuthReqId,
            rebuiltByTheHost,
            new ClientInfo(ClientId) { BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Poll },
            _expiresIn);

        Assert.Equal(clientNamedNoScope, written?.AuthorizedGrant.Context.ClientNamedNoScope);
    }

    [Fact]
    public async Task CompleteAuthenticationAsync_PollMode_OnlyUpdatesStorage()
    {
        var authSession = new AuthSession(UserId, "session_123", TimeProvider.System.GetUtcNow(), "backchannel");
        var context = new AuthorizationContext(ClientId, [Scopes.OpenId], null);
        var request = new BackChannelAuthenticationRequest(new AuthorizedGrant(authSession, context), TimeProvider.System.GetUtcNow().AddMinutes(5))
        {
            Status = BackChannelAuthenticationStatus.Pending,
            ClientNotificationEndpoint = null,
            ClientNotificationToken = null,
        };

        var clientInfo = new ClientInfo(ClientId)
        {
            BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Poll,
        };

        _storage.Setup(s => s.UpdateAsync(TestTenant.Matched, AuthReqId, request, _expiresIn))
            .Returns(Task.CompletedTask);

        var handler = CreatePollModeHandler();

        await handler.CompleteAuthenticationAsync(SingleIssuer.Tenant, AuthReqId, request, clientInfo, _expiresIn);

        _storage.Verify(s => s.UpdateAsync(TestTenant.Matched, AuthReqId, request, _expiresIn), Times.Once);
        _notificationService.Verify(
            n => n.SendAsync(It.IsAny<Uri>(), It.IsAny<string>(), It.IsAny<IBackChannelNotificationRequest>(), It.IsAny<string>()),
            Times.Never);
    }

    [Fact]
    public async Task CompleteAuthenticationAsync_NullToken_OnlyUpdatesStorage()
    {
        var authSession = new AuthSession(UserId, "session_123", TimeProvider.System.GetUtcNow(), "backchannel");
        var context = new AuthorizationContext(ClientId, [Scopes.OpenId], null);
        var request = new BackChannelAuthenticationRequest(new AuthorizedGrant(authSession, context), TimeProvider.System.GetUtcNow().AddMinutes(5))
        {
            Status = BackChannelAuthenticationStatus.Pending,
            ClientNotificationEndpoint = _notificationEndpoint,
            ClientNotificationToken = null,
        };

        var clientInfo = new ClientInfo(ClientId)
        {
            BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Ping,
        };

        _storage.Setup(s => s.UpdateAsync(TestTenant.Matched, AuthReqId, request, _expiresIn))
            .Returns(Task.CompletedTask);

        var handler = CreatePingModeHandler();

        await handler.CompleteAuthenticationAsync(SingleIssuer.Tenant, AuthReqId, request, clientInfo, _expiresIn);

        _storage.Verify(s => s.UpdateAsync(TestTenant.Matched, AuthReqId, request, _expiresIn), Times.Once);
        _notificationService.Verify(
            n => n.SendAsync(It.IsAny<Uri>(), It.IsAny<string>(), It.IsAny<IBackChannelNotificationRequest>(), It.IsAny<string>()),
            Times.Never);
    }

    [Fact]
    public async Task CompleteAuthenticationAsync_NullEndpoint_OnlyUpdatesStorage()
    {
        var authSession = new AuthSession(UserId, "session_123", TimeProvider.System.GetUtcNow(), "backchannel");
        var context = new AuthorizationContext(ClientId, [Scopes.OpenId], null);
        var request = new BackChannelAuthenticationRequest(new AuthorizedGrant(authSession, context), TimeProvider.System.GetUtcNow().AddMinutes(5))
        {
            Status = BackChannelAuthenticationStatus.Pending,
            ClientNotificationEndpoint = null,
            ClientNotificationToken = NotificationToken,
        };

        var clientInfo = new ClientInfo(ClientId)
        {
            BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Ping,
        };

        _storage.Setup(s => s.UpdateAsync(TestTenant.Matched, AuthReqId, request, _expiresIn))
            .Returns(Task.CompletedTask);

        var handler = CreatePingModeHandler();

        await handler.CompleteAuthenticationAsync(SingleIssuer.Tenant, AuthReqId, request, clientInfo, _expiresIn);

        _storage.Verify(s => s.UpdateAsync(TestTenant.Matched, AuthReqId, request, _expiresIn), Times.Once);
        _notificationService.Verify(
            n => n.SendAsync(It.IsAny<Uri>(), It.IsAny<string>(), It.IsAny<IBackChannelNotificationRequest>(), It.IsAny<string>()),
            Times.Never);
    }

    [Fact]
    public async Task CompleteAuthenticationAsync_PassesCorrectExpirationTime()
    {
        var customExpiry = TimeSpan.FromMinutes(10);
        var authSession = new AuthSession(UserId, "session_123", TimeProvider.System.GetUtcNow(), "backchannel");
        var context = new AuthorizationContext(ClientId, [Scopes.OpenId], null);
        var request = new BackChannelAuthenticationRequest(new AuthorizedGrant(authSession, context), TimeProvider.System.GetUtcNow().AddMinutes(5))
        {
            Status = BackChannelAuthenticationStatus.Pending,
        };

        var clientInfo = new ClientInfo(ClientId)
        {
            BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Poll,
        };

        _storage.Setup(s => s.UpdateAsync(TestTenant.Matched, AuthReqId, request, customExpiry))
            .Returns(Task.CompletedTask);

        var handler = CreatePollModeHandler();

        await handler.CompleteAuthenticationAsync(SingleIssuer.Tenant, AuthReqId, request, clientInfo, customExpiry);

        _storage.Verify(s => s.UpdateAsync(TestTenant.Matched, AuthReqId, request, customExpiry), Times.Once);
    }

    [Fact]
    public async Task CompleteAuthenticationAsync_PassesCorrectNotificationParameters()
    {
        var authSession = new AuthSession(UserId, "session_123", TimeProvider.System.GetUtcNow(), "backchannel");
        var context = new AuthorizationContext(ClientId, [Scopes.OpenId], null);
        var request = new BackChannelAuthenticationRequest(new AuthorizedGrant(authSession, context), TimeProvider.System.GetUtcNow().AddMinutes(5))
        {
            Status = BackChannelAuthenticationStatus.Pending,
            ClientNotificationEndpoint = _notificationEndpoint,
            ClientNotificationToken = NotificationToken,
        };
        StoredRecordIs(request);

        var clientInfo = new ClientInfo(ClientId)
        {
            BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Ping,
        };

        _storage.Setup(s => s.UpdateAsync(TestTenant.Matched, AuthReqId, request, _expiresIn))
            .Returns(Task.CompletedTask);

        _notificationService.Setup(n => n.SendAsync(_notificationEndpoint, NotificationToken, It.IsAny<IBackChannelNotificationRequest>(), BackchannelTokenDeliveryModes.Ping))
            .ReturnsAsync(true);

        var handler = CreatePingModeHandler();

        await handler.CompleteAuthenticationAsync(SingleIssuer.Tenant, AuthReqId, request, clientInfo, _expiresIn);

        _notificationService.Verify(
            n => n.SendAsync(_notificationEndpoint, NotificationToken, It.IsAny<IBackChannelNotificationRequest>(), BackchannelTokenDeliveryModes.Ping),
            Times.Once);
    }

    [Fact]
    public async Task CompleteAuthenticationAsync_PushMode_GeneratesAndDeliversTokens()
    {
        var authSession = new AuthSession(UserId, "session_123", TimeProvider.System.GetUtcNow(), "backchannel");
        var context = new AuthorizationContext(ClientId, [Scopes.OpenId], null);
        var request = new BackChannelAuthenticationRequest(new AuthorizedGrant(authSession, context), TimeProvider.System.GetUtcNow().AddMinutes(5))
        {
            Status = BackChannelAuthenticationStatus.Pending,
            ClientNotificationEndpoint = _notificationEndpoint,
            ClientNotificationToken = NotificationToken,
        };
        StoredRecordIs(request);

        var clientInfo = new ClientInfo(ClientId)
        {
            BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Push,
        };

        var jwt = new Jwt.JsonWebToken();
        var tokenIssued = new TokenIssued(
            new EncodedJsonWebToken(jwt, EncodedAccessToken),
            TokenTypes.Bearer,
            TimeSpan.FromHours(1),
            new Uri(TokenExchangeTokenTypes.AccessToken));

        _tokenRequestProcessor.Setup(p => p.ProcessAsync(TestTenant.Matched, It.IsAny<ValidTokenRequest>()))
            .ReturnsAsync((Result<TokenIssued, OidcError>)(tokenIssued));

        _notificationService.Setup(s => s.SendAsync(
                _notificationEndpoint,
                NotificationToken,
                It.IsAny<IBackChannelNotificationRequest>(),
                BackchannelTokenDeliveryModes.Push))
            .ReturnsAsync(true);

        _storage.Setup(s => s.UpdateAsync(TestTenant.Matched, AuthReqId, request, _expiresIn)).Returns(Task.CompletedTask);

        _storage.Setup(s => s.TryRemoveAsync(TestTenant.Matched, AuthReqId)).ReturnsAsync(request);

        var handler = CreatePushModeHandler();

        await handler.CompleteAuthenticationAsync(SingleIssuer.Tenant, AuthReqId, request, clientInfo, _expiresIn);

        _tokenRequestProcessor.Verify(p => p.ProcessAsync(TestTenant.Matched, It.IsAny<ValidTokenRequest>()), Times.Once);
        _notificationService.Verify(
            s => s.SendAsync(_notificationEndpoint, NotificationToken, It.IsAny<IBackChannelNotificationRequest>(), BackchannelTokenDeliveryModes.Push),
            Times.Once);

        // Taken once, and nothing written back: push leaves no record behind.
        _storage.Verify(s => s.TryRemoveAsync(TestTenant.Matched, AuthReqId), Times.Once);
        _storage.Verify(
            s => s.UpdateAsync(It.IsAny<TenantDefinition>(), It.IsAny<string>(), It.IsAny<BackChannelAuthenticationRequest>(), It.IsAny<TimeSpan>()),
            Times.Never);
    }

    // Nothing retries a failed push delivery; the first completion took the request, which refuses a second one.
    [Fact]
    public async Task CompleteAuthenticationAsync_PushMode_DeliveryFails_LeavesNothingToCompleteAgain()
    {
        var request = CreateRequest(UserId, null);
        request.ClientNotificationEndpoint = _notificationEndpoint;
        _storage.Setup(s => s.TryRemoveAsync(TestTenant.Matched, AuthReqId)).ReturnsAsync(request);

        _tokenRequestProcessor.Setup(p => p.ProcessAsync(TestTenant.Matched, It.IsAny<ValidTokenRequest>()))
            .ReturnsAsync((Result<TokenIssued, OidcError>)new TokenIssued(
                new EncodedJsonWebToken(new Jwt.JsonWebToken(), EncodedAccessToken),
                TokenTypes.Bearer,
                TimeSpan.FromHours(1),
                new Uri(TokenExchangeTokenTypes.AccessToken)));
        _notificationService.Setup(s => s.SendAsync(
                _notificationEndpoint,
                NotificationToken,
                It.IsAny<IBackChannelNotificationRequest>(),
                BackchannelTokenDeliveryModes.Push))
            .ReturnsAsync(false);

        var handler = CreatePushModeHandler();
        await handler.CompleteAuthenticationAsync(SingleIssuer.Tenant, AuthReqId, request, PushClient(), _expiresIn);

        _storage.Verify(s => s.TryRemoveAsync(TestTenant.Matched, AuthReqId), Times.Once);
        _storage.Verify(
            s => s.UpdateAsync(It.IsAny<TenantDefinition>(), It.IsAny<string>(), It.IsAny<BackChannelAuthenticationRequest>(), It.IsAny<TimeSpan>()),
            Times.Never);

        StoredRecordReads(null);
        await Assert.ThrowsAsync<InvalidOperationException>(
            () => handler.CompleteAuthenticationAsync(SingleIssuer.Tenant, AuthReqId, request, PushClient(), _expiresIn));
    }

    // Removed, not denied: a push client never polls, so a status it cannot read would sit until expiry.
    [Fact]
    public async Task CompleteAuthenticationAsync_PushMode_TokenGenerationFails_RemovesRequestAndSendsTransactionFailed()
    {
        var authSession = new AuthSession(UserId, "session_123", TimeProvider.System.GetUtcNow(), "backchannel");
        var context = new AuthorizationContext(ClientId, [Scopes.OpenId], null);
        var request = new BackChannelAuthenticationRequest(new AuthorizedGrant(authSession, context), TimeProvider.System.GetUtcNow().AddMinutes(5))
        {
            Status = BackChannelAuthenticationStatus.Pending,
            ClientNotificationEndpoint = _notificationEndpoint,
            ClientNotificationToken = NotificationToken,
        };
        StoredRecordIs(request);

        var clientInfo = new ClientInfo(ClientId)
        {
            BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Push,
        };

        var error = new OidcError(ErrorCodes.InvalidRequest, "Token generation failed");

        _tokenRequestProcessor.Setup(p => p.ProcessAsync(TestTenant.Matched, It.IsAny<ValidTokenRequest>()))
            .ReturnsAsync((Result<TokenIssued, OidcError>)(error));

        _storage.Setup(s => s.UpdateAsync(TestTenant.Matched, AuthReqId, request, _expiresIn)).Returns(Task.CompletedTask);

        _storage.Setup(s => s.TryRemoveAsync(TestTenant.Matched, AuthReqId)).ReturnsAsync(request);
        NotificationsAreAccepted();

        var handler = CreatePushModeHandler();

        await handler.CompleteAuthenticationAsync(SingleIssuer.Tenant, AuthReqId, request, clientInfo, _expiresIn);

        _tokenRequestProcessor.Verify(p => p.ProcessAsync(TestTenant.Matched, It.IsAny<ValidTokenRequest>()), Times.Once);
        VerifyPushErrorSent(ErrorCodes.TransactionFailed);
        _storage.Verify(
            s => s.TryRemoveAsync(TestTenant.Matched, AuthReqId),
            Times.Once);
    }

    [Fact]
    public async Task CompleteAuthenticationAsync_PushMode_WithoutAToken_RecordsTheEndpointOnOneLine()
    {
        var authSession = new AuthSession(UserId, "session_123", TimeProvider.System.GetUtcNow(), "backchannel");
        var context = new AuthorizationContext(ClientId, [Scopes.OpenId], null);
        var request = new BackChannelAuthenticationRequest(new AuthorizedGrant(authSession, context), TimeProvider.System.GetUtcNow().AddMinutes(5))
        {
            Status = BackChannelAuthenticationStatus.Pending,
            ClientNotificationEndpoint = new Uri($"{_notificationEndpoint}?\r\nsecond line"),
        };
        StoredRecordIs(request);
        _storage.Setup(s => s.TryRemoveAsync(TestTenant.Matched, AuthReqId)).ReturnsAsync(request);
        var loggers = new RecordingLoggerFactory();

        await CreatePushModeHandler(logger: loggers.CreateLogger<PushModeCompletionHandler>())
            .CompleteAuthenticationAsync(
                SingleIssuer.Tenant,
                AuthReqId,
                request,
                new ClientInfo(ClientId) { BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Push },
                _expiresIn);

        var record = Assert.Single(
            loggers.Entries,
            entry => entry.EventId.Id == LogEvents.Device.AuthenticationCompletionHandler.MissingNotificationConfig);
        Assert.Contains("second line", record.Message);
        Assert.DoesNotContain(record.Message, char.IsControl);
    }

    // A refusal by the client's formatter is already logged at its level; any other failure is logged nowhere else.
    [Theory]
    [InlineData(ClientJwtRefusalCause.AlgorithmOutsideProfile, LogLevel.Information)]
    [InlineData(ClientJwtRefusalCause.NoTenantSigningKey, LogLevel.Information)]
    [InlineData(ClientJwtRefusalCause.NoClientEncryptionKey, LogLevel.Information)]
    [InlineData(null, LogLevel.Error)]
    public async Task CompleteAuthenticationAsync_PushMode_TokensNotIssued_AreRecordedWithTheRequest(
        ClientJwtRefusalCause? cause, LogLevel expected)
    {
        var authSession = new AuthSession(UserId, "session_123", TimeProvider.System.GetUtcNow(), "backchannel");
        var context = new AuthorizationContext(ClientId, [Scopes.OpenId], null);
        var request = new BackChannelAuthenticationRequest(new AuthorizedGrant(authSession, context), TimeProvider.System.GetUtcNow().AddMinutes(5))
        {
            Status = BackChannelAuthenticationStatus.Pending,
            ClientNotificationEndpoint = _notificationEndpoint,
            ClientNotificationToken = NotificationToken,
        };
        StoredRecordIs(request);
        var clientInfo = new ClientInfo(ClientId) { BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Push };
        OidcError error = cause is { } named
            ? new ClientJwtRefusal(named, "cannot be signed")
            : new OidcError(ErrorCodes.InvalidRequest, "Token generation failed");
        _tokenRequestProcessor.Setup(p => p.ProcessAsync(TestTenant.Matched, It.IsAny<ValidTokenRequest>()))
            .ReturnsAsync((Result<TokenIssued, OidcError>)error);
        _storage.Setup(s => s.TryRemoveAsync(TestTenant.Matched, AuthReqId)).ReturnsAsync(request);
        NotificationsAreAccepted();
        var loggers = new RecordingLoggerFactory();

        await CreatePushModeHandler(logger: loggers.CreateLogger<PushModeCompletionHandler>())
            .CompleteAuthenticationAsync(SingleIssuer.Tenant, AuthReqId, request, clientInfo, _expiresIn);

        VerifyPushErrorSent(ErrorCodes.TransactionFailed);
        var entry = Assert.Single(
            loggers.Entries,
            entry => entry.EventId.Id == LogEvents.Device.PushModeCompletionHandler.TokenGenerationFailed);
        Assert.Equal(expected, entry.Level);
    }

    [Fact]
    public async Task CompleteAuthenticationAsync_PushMode_WhenIssuingTokensThrows_SendsTransactionFailedAndRethrows()
    {
        var authSession = new AuthSession(UserId, "session_123", TimeProvider.System.GetUtcNow(), "backchannel");
        var context = new AuthorizationContext(ClientId, [Scopes.OpenId], null);
        var request = new BackChannelAuthenticationRequest(new AuthorizedGrant(authSession, context), TimeProvider.System.GetUtcNow().AddMinutes(5))
        {
            Status = BackChannelAuthenticationStatus.Pending,
            ClientNotificationEndpoint = _notificationEndpoint,
            ClientNotificationToken = NotificationToken,
        };
        StoredRecordIs(request);

        var clientInfo = new ClientInfo(ClientId)
        {
            BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Push,
        };

        var fault = new InvalidOperationException("The signing key is unavailable");
        _tokenRequestProcessor.Setup(p => p.ProcessAsync(TestTenant.Matched, It.IsAny<ValidTokenRequest>())).ThrowsAsync(fault);
        _storage.Setup(s => s.TryRemoveAsync(TestTenant.Matched, AuthReqId)).ReturnsAsync(request);
        NotificationsAreAccepted();

        var logger = new Mock<ILogger<PushModeCompletionHandler>>();
        // [LoggerMessage] gates each call on IsEnabled, which a loose mock answers false
        logger.Setup(l => l.IsEnabled(It.IsAny<LogLevel>())).Returns(true);

        var thrown = await Assert.ThrowsAsync<InvalidOperationException>(() => CreatePushModeHandler(logger: logger.Object)
            .CompleteAuthenticationAsync(SingleIssuer.Tenant, AuthReqId, request, clientInfo, _expiresIn));

        Assert.Same(fault, thrown);
        _tokenRequestProcessor.Verify(p => p.ProcessAsync(TestTenant.Matched, It.IsAny<ValidTokenRequest>()), Times.Once);
        VerifyPushErrorSent(ErrorCodes.TransactionFailed);
        _storage.Verify(s => s.TryRemoveAsync(TestTenant.Matched, AuthReqId), Times.Once);
        logger.Verify(
            l => l.Log(
                LogLevel.Error,
                It.Is<EventId>(id => id.Id == LogEvents.Device.PushModeCompletionHandler.TokenIssuanceFaulted),
                It.IsAny<It.IsAnyType>(),
                fault,
                It.IsAny<Func<It.IsAnyType, Exception?, string>>()),
            Times.Once);
    }

    [Fact]
    public async Task CompleteAuthenticationAsync_PushMode_MissingEndpoint_RemovesRequest()
    {
        var authSession = new AuthSession(UserId, "session_123", TimeProvider.System.GetUtcNow(), "backchannel");
        var context = new AuthorizationContext(ClientId, [Scopes.OpenId], null);
        var request = new BackChannelAuthenticationRequest(
            new AuthorizedGrant(authSession, context), TimeProvider.System.GetUtcNow().AddMinutes(5))
        {
            Status = BackChannelAuthenticationStatus.Pending,
            ClientNotificationEndpoint = null,
            ClientNotificationToken = NotificationToken,
        };

        var clientInfo = new ClientInfo(ClientId)
        {
            BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Push,
        };

        _storage.Setup(s => s.TryRemoveAsync(TestTenant.Matched, AuthReqId)).ReturnsAsync(request);

        await CreatePushModeHandler().CompleteAuthenticationAsync(SingleIssuer.Tenant, AuthReqId, request, clientInfo, _expiresIn);

        _storage.Verify(s => s.TryRemoveAsync(TestTenant.Matched, AuthReqId), Times.Once);

        // The half that separates this from ping, and the reason the override exists.
        _storage.Verify(
            s => s.UpdateAsync(It.IsAny<TenantDefinition>(), It.IsAny<string>(), It.IsAny<BackChannelAuthenticationRequest>(), It.IsAny<TimeSpan>()),
            Times.Never);

        _tokenRequestProcessor.Verify(p => p.ProcessAsync(TestTenant.Matched, It.IsAny<ValidTokenRequest>()), Times.Never);
        _notificationService.Verify(
            s => s.SendAsync(It.IsAny<Uri>(), It.IsAny<string>(), It.IsAny<IBackChannelNotificationRequest>(), It.IsAny<string>()),
            Times.Never);
    }

    [Fact]
    public async Task CompleteAuthenticationAsync_PushMode_MissingToken_RemovesRequest()
    {
        var authSession = new AuthSession(UserId, "session_123", TimeProvider.System.GetUtcNow(), "backchannel");
        var context = new AuthorizationContext(ClientId, [Scopes.OpenId], null);
        var request = new BackChannelAuthenticationRequest(
            new AuthorizedGrant(authSession, context), TimeProvider.System.GetUtcNow().AddMinutes(5))
        {
            Status = BackChannelAuthenticationStatus.Pending,
            ClientNotificationEndpoint = new Uri("https://client.example/ciba"),
            ClientNotificationToken = null,
        };

        var clientInfo = new ClientInfo(ClientId)
        {
            BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Push,
        };

        _storage.Setup(s => s.TryRemoveAsync(TestTenant.Matched, AuthReqId)).ReturnsAsync(request);

        await CreatePushModeHandler().CompleteAuthenticationAsync(SingleIssuer.Tenant, AuthReqId, request, clientInfo, _expiresIn);

        _storage.Verify(s => s.TryRemoveAsync(TestTenant.Matched, AuthReqId), Times.Once);
        _storage.Verify(
            s => s.UpdateAsync(It.IsAny<TenantDefinition>(), It.IsAny<string>(), It.IsAny<BackChannelAuthenticationRequest>(), It.IsAny<TimeSpan>()),
            Times.Never);

        _tokenRequestProcessor.Verify(p => p.ProcessAsync(TestTenant.Matched, It.IsAny<ValidTokenRequest>()), Times.Never);
        _notificationService.Verify(
            s => s.SendAsync(It.IsAny<Uri>(), It.IsAny<string>(), It.IsAny<IBackChannelNotificationRequest>(), It.IsAny<string>()),
            Times.Never);
    }

    [Fact]
    public async Task CompleteAuthenticationAsync_PingMode_MissingEndpoint_SetsStatusToDenied()
    {
        var authSession = new AuthSession(UserId, "session_123", TimeProvider.System.GetUtcNow(), "backchannel");
        var context = new AuthorizationContext(ClientId, [Scopes.OpenId], null);
        var request = new BackChannelAuthenticationRequest(new AuthorizedGrant(authSession, context), TimeProvider.System.GetUtcNow().AddMinutes(5))
        {
            Status = BackChannelAuthenticationStatus.Pending,
            ClientNotificationEndpoint = null,
            ClientNotificationToken = NotificationToken,
        };

        var clientInfo = new ClientInfo(ClientId)
        {
            BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Ping,
        };

        _storage.Setup(s => s.UpdateAsync(TestTenant.Matched, AuthReqId, It.IsAny<BackChannelAuthenticationRequest>(), _expiresIn))
            .Returns(Task.CompletedTask);

        var handler = CreatePingModeHandler();

        await handler.CompleteAuthenticationAsync(SingleIssuer.Tenant, AuthReqId, request, clientInfo, _expiresIn);

        _storage.Verify(
            s => s.UpdateAsync(TestTenant.Matched, AuthReqId, It.Is<BackChannelAuthenticationRequest>(r => r.Status == BackChannelAuthenticationStatus.Denied), _expiresIn),
            Times.Once);
        _notificationService.Verify(
            s => s.SendAsync(It.IsAny<Uri>(), It.IsAny<string>(), It.IsAny<IBackChannelNotificationRequest>(), It.IsAny<string>()),
            Times.Never);
        _tokenRequestProcessor.Verify(p => p.ProcessAsync(TestTenant.Matched, It.IsAny<ValidTokenRequest>()), Times.Never);
    }

    // A poll client learns of a refusal by polling, so the request is kept as denied.
    [Fact]
    public async Task CompleteAuthenticationAsync_WhenAuthenticatedUserIsNotTheOneRequested_DeniesAndDoesNotDeliver()
    {
        var request = CreateRequest("somebody-else", requested: UserId);
        _storage
            .Setup(s => s.UpdateAsync(TestTenant.Matched, AuthReqId, request, _expiresIn))
            .Returns(Task.CompletedTask);

        await CreatePollModeHandler().CompleteAuthenticationAsync(
            SingleIssuer.Tenant,
            AuthReqId, request, PollClient(), _expiresIn);

        Assert.Equal(BackChannelAuthenticationStatus.Denied, request.Status);
        _storage.Verify(s => s.UpdateAsync(TestTenant.Matched, AuthReqId, request, _expiresIn), Times.Once);
    }

    // Without the signal a waiting long-poll answers only when its window runs out.
    [Fact]
    public async Task CompleteAuthenticationAsync_PollMode_WhenRefused_NotifiesWaiters()
    {
        var notifier = new Mock<IBackChannelLongPollingService>(MockBehavior.Strict);
        notifier
            .Setup(n => n.NotifyStatusChangeAsync(AuthReqId, BackChannelAuthenticationStatus.Denied))
            .Returns(Task.CompletedTask);

        var request = CreateRequest("somebody-else", requested: UserId);
        _storage
            .Setup(s => s.UpdateAsync(TestTenant.Matched, AuthReqId, request, _expiresIn))
            .Returns(Task.CompletedTask);

        var handler = new PollModeCompletionHandler(
            Mock.Of<ILogger<PollModeCompletionHandler>>(), TestFingerprints.Instance, _storage.Object, PublicSubjects(),
            TimeProvider.System, notifier.Object);

        await handler.CompleteAuthenticationAsync(SingleIssuer.Tenant, AuthReqId, request, PollClient(), _expiresIn);

        Assert.Equal(BackChannelAuthenticationStatus.Denied, request.Status);
        notifier.Verify(
            n => n.NotifyStatusChangeAsync(AuthReqId, BackChannelAuthenticationStatus.Denied), Times.Once);
    }

    // Ping too: its client may poll before the notification arrives. Push has no waiters, as it cannot poll.
    [Theory]
    [InlineData(BackchannelTokenDeliveryModes.Poll)]
    [InlineData(BackchannelTokenDeliveryModes.Ping)]
    public async Task CompleteAuthenticationAsync_WhenApproved_NotifiesWaiters(string deliveryMode)
    {
        var notifier = new Mock<IBackChannelLongPollingService>(MockBehavior.Strict);
        notifier
            .Setup(n => n.NotifyStatusChangeAsync(AuthReqId, BackChannelAuthenticationStatus.Authenticated))
            .Returns(Task.CompletedTask);

        var isPing = deliveryMode == BackchannelTokenDeliveryModes.Ping;

        var request = CreateRequest(UserId, requested: UserId);
        if (isPing)
        {
            // Without an endpoint ping refuses before storing an approval, and the row would measure the denial path.
            request.ClientNotificationEndpoint = _notificationEndpoint;
            _notificationService
                .Setup(s => s.SendAsync(
                    It.IsAny<Uri>(),
                    It.IsAny<string>(),
                    It.IsAny<IBackChannelNotificationRequest>(),
                    It.IsAny<string>()))
                .ReturnsAsync(true);
        }

        _storage
            .Setup(s => s.UpdateAsync(TestTenant.Matched, AuthReqId, request, _expiresIn))
            .Returns(Task.CompletedTask);
        AuthenticationCompletionHandler handler = isPing
            ? new PingModeCompletionHandler(
                Mock.Of<ILogger<PingModeCompletionHandler>>(), TestFingerprints.Instance, _storage.Object, PublicSubjects(),
                _notificationService.Object, TimeProvider.System, notifier.Object)
            : new PollModeCompletionHandler(
                Mock.Of<ILogger<PollModeCompletionHandler>>(), TestFingerprints.Instance, _storage.Object, PublicSubjects(),
                TimeProvider.System, notifier.Object);

        await handler.CompleteAuthenticationAsync(
            SingleIssuer.Tenant,
            AuthReqId, request, isPing ? PingClient() : PollClient(), _expiresIn);

        Assert.Equal(BackChannelAuthenticationStatus.Authenticated, request.Status);
        notifier.Verify(
            n => n.NotifyStatusChangeAsync(AuthReqId, BackChannelAuthenticationStatus.Authenticated),
            Times.Once);
    }

    [Fact]
    public async Task CompleteAuthenticationAsync_PushMode_WhenNotConfiguredAndAlreadyTaken_Refuses()
    {
        var request = CreateRequest(UserId, requested: null);
        _storage.Setup(s => s.TryRemoveAsync(TestTenant.Matched, AuthReqId)).ReturnsAsync((BackChannelAuthenticationRequest?)null);

        await Assert.ThrowsAsync<InvalidOperationException>(
            () => CreatePushModeHandler().CompleteAuthenticationAsync(SingleIssuer.Tenant, AuthReqId, request, PushClient(), _expiresIn));

        _notificationService.VerifyNoOtherCalls();
    }

    private void NotificationsAreAccepted()
        => _notificationService
            .Setup(s => s.SendAsync(
                It.IsAny<Uri>(),
                It.IsAny<string>(),
                It.IsAny<IBackChannelNotificationRequest>(),
                It.IsAny<string>()))
            .ReturnsAsync(true);

    // The push error payload of CIBA Core 1.0 section 12; the description is prose and is not compared.
    private void VerifyPushErrorSent(string error)
    {
        _notificationService.Verify(
            n => n.SendAsync(
                _notificationEndpoint,
                NotificationToken,
                It.Is<IBackChannelNotificationRequest>(payload =>
                    payload is BackChannelPushErrorNotificationRequest
                    && payload.AuthenticationRequestId == AuthReqId
                    && ((BackChannelPushErrorNotificationRequest)payload).Error == error),
                BackchannelTokenDeliveryModes.Push),
            Times.Once);
        _notificationService.Verify(
            n => n.SendAsync(
                It.IsAny<Uri>(),
                It.IsAny<string>(),
                It.Is<IBackChannelNotificationRequest>(payload => payload is BackChannelPushNotificationRequest),
                It.IsAny<string>()),
            Times.Never);
    }

    private void StoredRecordIs(BackChannelAuthenticationRequest stored)
        => _storage.Setup(s => s.TryGetAsync(TestTenant.Matched, It.IsAny<string>())).ReturnsAsync(stored);

    // Minting and delivery would both succeed, so only the refusal can keep the tokens from the client.
    [Fact]
    public async Task CompleteAuthenticationAsync_PushMode_WhenTheEssentialAcrIsUnmet_RemovesTheRequest()
    {
        var request = CreateRequestRequiring(StrongLevel, WeakLevel);
        request.ClientNotificationEndpoint = _notificationEndpoint;
        StoredRecordIs(request);

        _tokenRequestProcessor.Setup(p => p.ProcessAsync(TestTenant.Matched, It.IsAny<ValidTokenRequest>()))
            .ReturnsAsync((Result<TokenIssued, OidcError>)new TokenIssued(
                new EncodedJsonWebToken(new Jwt.JsonWebToken(), EncodedAccessToken),
                TokenTypes.Bearer,
                TimeSpan.FromHours(1),
                new Uri(TokenExchangeTokenTypes.AccessToken)));
        _notificationService.Setup(s => s.SendAsync(
                _notificationEndpoint,
                NotificationToken,
                It.IsAny<IBackChannelNotificationRequest>(),
                BackchannelTokenDeliveryModes.Push))
            .ReturnsAsync(true);
        _storage.Setup(s => s.UpdateAsync(TestTenant.Matched, AuthReqId, request, _expiresIn)).Returns(Task.CompletedTask);
        _storage
            .Setup(s => s.TryRemoveAsync(TestTenant.Matched, AuthReqId))
            .ReturnsAsync(request);

        await CreatePushModeHandler().CompleteAuthenticationAsync(
            SingleIssuer.Tenant,
            AuthReqId, request, PushClient(), _expiresIn);

        _storage.Verify(s => s.TryRemoveAsync(TestTenant.Matched, AuthReqId), Times.Once);
        _tokenRequestProcessor.Verify(p => p.ProcessAsync(TestTenant.Matched, It.IsAny<ValidTokenRequest>()), Times.Never);
        VerifyPushErrorSent(ErrorCodes.AccessDenied);
    }

    private const string EncodedAccessToken = "access_token_jwt";
    private const string StrongLevel = "urn:example:acr:strong";
    private const string WeakLevel = "urn:example:acr:weak";

    private static BackChannelAuthenticationRequest CreateRequestRequiring(string required, string? authenticated) =>
        new(
            new AuthorizedGrant(
                new AuthSession(UserId, "session_1", DateTimeOffset.UnixEpoch, "test")
                {
                    AuthContextClassRef = authenticated,
                },
                new AuthorizationContext(ClientId, [Scopes.OpenId], EssentialAcr(required))),
            StillPendingUntil)
        {
            ClientNotificationToken = NotificationToken,
        };

    private static RequestedClaims EssentialAcr(string level) => new()
    {
        IdToken = new()
        {
            [IanaClaimTypes.Acr] = new RequestedClaimDetails { Essential = true, Values = [level] },
        },
    };

    private static ClientInfo PollClient() => new(ClientId)
    {
        BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Poll,
    };

    // Nothing can be sent and a push client cannot poll, so denying would strand the request until it expired.
    [Fact]
    public async Task CompleteAuthenticationAsync_PushMode_WhenNotConfiguredForDelivery_RemovesTheRequest()
    {
        var request = CreateRequest(UserId, requested: null);
        request.ClientNotificationToken = null;

        _storage
            .Setup(s => s.TryRemoveAsync(TestTenant.Matched, AuthReqId))
            .ReturnsAsync(request);

        await CreatePushModeHandler().CompleteAuthenticationAsync(
            SingleIssuer.Tenant,
            AuthReqId, request, PushClient(), _expiresIn);

        _storage.Verify(s => s.TryRemoveAsync(TestTenant.Matched, AuthReqId), Times.Once);
        _storage.Verify(
            s => s.UpdateAsync(It.IsAny<TenantDefinition>(), It.IsAny<string>(), It.IsAny<BackChannelAuthenticationRequest>(), It.IsAny<TimeSpan>()),
            Times.Never);
    }

    private static ClientInfo PingClient() => new(ClientId)
    {
        BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Ping,
        BackChannelClientNotificationEndpoint = new Uri("https://client.example.com/ciba/notify"),
    };

    private static ClientInfo PushClient() => new(ClientId)
    {
        BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Push,
        BackChannelClientNotificationEndpoint = new Uri("https://client.example.com/ciba/notify"),
    };

    // The stored record is the SAME instance, as for a host answering with a copy; a test needing another
    // arranges its own.
    private BackChannelAuthenticationRequest CreateRequest(string authenticated, string? requested)
    {
        var request = new BackChannelAuthenticationRequest(
            new AuthorizedGrant(
                new AuthSession(authenticated, "session_1", DateTimeOffset.UnixEpoch, "test"),
                new AuthorizationContext(ClientId, [Scopes.OpenId], null)),
            StillPendingUntil)
        {
            RequestedSubjects = requested is null ? null : [requested],
            ClientNotificationToken = NotificationToken,
        };

        StoredRecordIs(request);
        return request;
    }

    // Poll and ping ask the validators at redemption. Asserted on the wiring, since a behavioural test passes
    // whether the validators were never asked or were asked and accepted.
    [Fact]
    public void OnlyThePushHandler_TakesThePerTypeValidators()
    {
        Assert.True(TakesThePolicy(typeof(PushModeCompletionHandler)));

        Assert.False(TakesThePolicy(typeof(AuthenticationCompletionHandler)));
        Assert.False(TakesThePolicy(typeof(PollModeCompletionHandler)));
        Assert.False(TakesThePolicy(typeof(PingModeCompletionHandler)));

        static bool TakesThePolicy(Type handler)
            => handler
                .GetConstructors(BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance)
                .SelectMany(constructor => constructor.GetParameters())
                .Any(parameter => parameter.ParameterType == typeof(IAuthorizationDetailsPolicy));
    }
    // The null row: a record that is gone (redeemed, expired, removed) has no status, so a check for
    // "not Pending" would let it through.
    [Theory]
    [InlineData(BackChannelAuthenticationStatus.Authenticated)]
    [InlineData(BackChannelAuthenticationStatus.Denied)]
    [InlineData(null)]
    public async Task CompleteAuthenticationAsync_PollMode_WhenTheStoreHasNoPendingRecord_Refuses(
        BackChannelAuthenticationStatus? already)
    {
        var request = CreateRequest(UserId, null);
        StoredRecordReads(already);

        var handler = CreatePollModeHandler();

        await Assert.ThrowsAsync<InvalidOperationException>(
            () => handler.CompleteAuthenticationAsync(SingleIssuer.Tenant, AuthReqId, request, PollClient(), _expiresIn));

        // It read the stored record and did nothing else: the guard consults storage, and refusing
        // costs no write.
        _storage.Verify(s => s.TryGetAsync(TestTenant.Matched, AuthReqId), Times.Once);
        _storage.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task CompleteAuthenticationAsync_WhenTheCallerMarkedItsOwnCopy_TheStoredRecordDecides()
    {
        var request = CreateRequest(UserId, null);

        // What a host may do to its own copy before calling, and what must not decide anything.
        request.Status = BackChannelAuthenticationStatus.Authenticated;

        StoredRecordReads(BackChannelAuthenticationStatus.Pending);
        _storage.Setup(s => s.UpdateAsync(TestTenant.Matched, AuthReqId, request, _expiresIn)).Returns(Task.CompletedTask);

        var handler = CreatePollModeHandler();

        await handler.CompleteAuthenticationAsync(SingleIssuer.Tenant, AuthReqId, request, PollClient(), _expiresIn);

        _storage.Verify(s => s.UpdateAsync(TestTenant.Matched, AuthReqId, request, _expiresIn), Times.Once);
    }

    [Theory]
    [InlineData(BackChannelAuthenticationStatus.Authenticated)]
    [InlineData(BackChannelAuthenticationStatus.Denied)]
    [InlineData(null)]
    public async Task CompleteAuthenticationAsync_PingMode_WhenTheStoreHasNoPendingRecord_Refuses(
        BackChannelAuthenticationStatus? already)
    {
        var request = CreateRequest(UserId, null);
        StoredRecordReads(already);
        request.ClientNotificationEndpoint = _notificationEndpoint;

        var handler = CreatePingModeHandler();

        await Assert.ThrowsAsync<InvalidOperationException>(
            () => handler.CompleteAuthenticationAsync(SingleIssuer.Tenant, AuthReqId, request, PingClient(), _expiresIn));

        // It read the stored record and did nothing else: the guard consults storage, and refusing
        // costs no write.
        _storage.Verify(s => s.TryGetAsync(TestTenant.Matched, AuthReqId), Times.Once);
        _storage.VerifyNoOtherCalls();
        _notificationService.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(BackChannelAuthenticationStatus.Authenticated)]
    [InlineData(BackChannelAuthenticationStatus.Denied)]
    [InlineData(null)]
    public async Task CompleteAuthenticationAsync_PushMode_WhenTheStoreHasNoPendingRecord_Refuses(
        BackChannelAuthenticationStatus? already)
    {
        var request = CreateRequest(UserId, null);
        StoredRecordReads(already);
        request.ClientNotificationEndpoint = _notificationEndpoint;

        var handler = CreatePushModeHandler();

        await Assert.ThrowsAsync<InvalidOperationException>(
            () => handler.CompleteAuthenticationAsync(SingleIssuer.Tenant, AuthReqId, request, PushClient(), _expiresIn));

        // It read the stored record and did nothing else: the guard consults storage, and refusing
        // costs no write.
        _storage.Verify(s => s.TryGetAsync(TestTenant.Matched, AuthReqId), Times.Once);
        _storage.VerifyNoOtherCalls();
        _notificationService.VerifyNoOtherCalls();
        _tokenRequestProcessor.VerifyNoOtherCalls();
    }

    // The take is the claim that decides between racing callers; the losing row drives that race without a clock.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task CompleteAuthenticationAsync_PushMode_TakesTheRequestBeforeMinting(bool won)
    {
        var request = CreateRequest(UserId, null);
        request.ClientNotificationEndpoint = _notificationEndpoint;

        var order = new List<string>();
        _storage
            .Setup(s => s.TryRemoveAsync(TestTenant.Matched, AuthReqId))
            .Callback(() => order.Add("taken"))
            .ReturnsAsync(won ? request : null);

        _tokenRequestProcessor
            .Setup(p => p.ProcessAsync(TestTenant.Matched, It.IsAny<ValidTokenRequest>()))
            .Callback(() => order.Add("minted"))
            .ReturnsAsync((Result<TokenIssued, OidcError>)(
                new TokenIssued(
                    new EncodedJsonWebToken(new Jwt.JsonWebToken(), EncodedAccessToken),
                    TokenTypes.Bearer,
                    TimeSpan.FromHours(1),
                    new Uri(TokenExchangeTokenTypes.AccessToken))));

        _notificationService
            .Setup(s => s.SendAsync(
                _notificationEndpoint, NotificationToken, It.IsAny<IBackChannelNotificationRequest>(),
                BackchannelTokenDeliveryModes.Push))
            .Callback(() => order.Add("delivered"))
            .ReturnsAsync(true);

        var completion = CreatePushModeHandler().CompleteAuthenticationAsync(SingleIssuer.Tenant, AuthReqId, request, PushClient(), _expiresIn);

        // The loser is refused rather than told it answered: its host must not believe tokens went out.
        if (won)
            await completion;
        else
            await Assert.ThrowsAsync<InvalidOperationException>(() => completion);

        Assert.Equal(won ? ["taken", "minted", "delivered"] : ["taken"], order);
    }
}
