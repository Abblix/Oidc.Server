// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using Abblix.Jwt;
using Abblix.Oidc.Server.Features.PairwiseIdentifiers;
using RequestedClaimDetails = Abblix.Oidc.Server.Model.RequestedClaimDetails;
using RequestedClaims = Abblix.Oidc.Server.Model.RequestedClaims;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.BackChannelAuthentication;
using Abblix.Oidc.Server.Features.BackChannelAuthentication.AuthenticationNotifiers;
using Abblix.Oidc.Server.Features.BackChannelAuthentication.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.RichAuthorizationRequests;
using Abblix.Oidc.Server.Features.Tokens;
using Abblix.Oidc.Server.Features.Tokens.Formatters;
using Abblix.Oidc.Server.Features.Tokens.Revocation;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Model;
using Abblix.Utils;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Moq;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Xunit;
using BackChannelAuthenticationRequest = Abblix.Oidc.Server.Features.BackChannelAuthentication.BackChannelAuthenticationRequest;

namespace Abblix.Oidc.Server.UnitTests.Features.BackChannelAuthentication;

/// <summary>
/// Unit tests for <see cref="AuthenticationCompletionHandler"/> verifying the coordination
/// between storage updates and ping mode notifications in CIBA flows.
/// </summary>
public partial class AuthenticationCompletionHandlerTests
{
    private const string AuthReqId = "auth_req_abc123";
    private const string EncodedAccessToken = "access_token_jwt";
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

    /// <summary>
    /// Arranges what the STORED record reads, which is what the completion guard consults. A null
    /// status arranges NO record at all, which is a different thing from a record reading anything.
    /// </summary>
    /// <remarks>
    /// A DISTINCT object from the one handed to the handler, deliberately. A caller may set Status on
    /// its own copy, so a fixture returning that same instance would make the caller's field and the
    /// stored one indistinguishable - and a guard reading the caller's would pass every row here while
    /// refusing those hosts on their first completion.
    /// </remarks>
    private void StoredRecordReads(BackChannelAuthenticationStatus? status)
    {
        if (status is not { } present)
        {
            _storage.Setup(s => s.TryGetAsync(It.IsAny<string>()))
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

        _storage.Setup(s => s.TryGetAsync(It.IsAny<string>())).ReturnsAsync(stored);
    }

    private static readonly DateTimeOffset ApprovedAt = new(2024, 1, 15, 11, 30, 0, TimeSpan.Zero);

    // Later than both clocks the handlers here read: ApprovedAt and the system one.
    private static DateTimeOffset StillPendingUntil => TimeProvider.System.GetUtcNow().AddHours(1);

    private PollModeCompletionHandler CreatePollModeHandler() =>
        new(Mock.Of<ILogger<PollModeCompletionHandler>>(), _storage.Object, PublicSubjects(), null,
            clock: new FakeTimeProvider(ApprovedAt));

    private PingModeCompletionHandler CreatePingModeHandler() =>
        new(Mock.Of<ILogger<PingModeCompletionHandler>>(), _storage.Object, PublicSubjects(),
            _notificationService.Object, clock: new FakeTimeProvider(ApprovedAt));

    private PushModeCompletionHandler CreatePushModeHandler(
        StubAuthorizationDetailsPolicy? policy = null,
        ILogger<PushModeCompletionHandler>? logger = null,
        IRevocationCutoffChecker? cutoffs = null,
        ClientSecurityProfile defaultProfile = ClientSecurityProfile.None) =>
        new(logger ?? Mock.Of<ILogger<PushModeCompletionHandler>>(), _storage.Object, PublicSubjects(),
            _notificationService.Object, _tokenRequestProcessor.Object,
            policy ?? StubAuthorizationDetailsPolicy.Accepting,
            cutoffs ?? Cutoffs(sessionRefused: false),
            Options.Create(new OidcOptions { DefaultSecurityProfile = defaultProfile }),
            clock: new FakeTimeProvider(ApprovedAt));

    private static IRevocationCutoffChecker Cutoffs(bool sessionRefused)
    {
        var cutoffs = new Mock<IRevocationCutoffChecker>(MockBehavior.Strict);
        cutoffs.Setup(c => c.IsSessionRefusedAsync(It.IsAny<AuthSession>())).ReturnsAsync(sessionRefused);
        return cutoffs.Object;
    }

    /// <summary>
    /// A converter for a public client, where what the client sees is the session's own subject.
    /// </summary>
    /// <remarks>
    /// The pairwise direction belongs to the shared comparison and is covered where that lives.
    /// </remarks>
    private static ISubjectTypeConverter PublicSubjects()
    {
        var converter = new Mock<ISubjectTypeConverter>(MockBehavior.Strict);
        converter
            .Setup(c => c.Convert(It.IsAny<string>(), It.IsAny<ClientInfo>()))
            .Returns((string subject, ClientInfo _) => subject);

        return converter.Object;
    }

    /// <summary>
    /// Verifies that when a ping mode request is completed, both storage update
    /// and notification are performed in the correct order.
    /// </summary>
    [Fact]
    public async Task CompleteAuthenticationAsync_PingMode_UpdatesStorageAndSendsNotification()
    {
        // Arrange
        var authSession = new AuthSession(UserId, "session_123", DateTimeOffset.UtcNow, "backchannel");
        var context = new AuthorizationContext(ClientId, [Scopes.OpenId], null);
        var request = new BackChannelAuthenticationRequest(new AuthorizedGrant(authSession, context), DateTimeOffset.UtcNow.AddMinutes(5))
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

        _storage.Setup(s => s.UpdateAsync(AuthReqId, request, _expiresIn))
            .Callback(() => callOrder.Add("update"))
            .Returns(Task.CompletedTask);

        _notificationService.Setup(n => n.SendAsync(_notificationEndpoint, NotificationToken, It.IsAny<IBackChannelNotificationRequest>(), BackchannelTokenDeliveryModes.Ping))
            .Callback(() => callOrder.Add("notify"))
            .ReturnsAsync(true);

        var handler = CreatePingModeHandler();

        // Act
        await handler.CompleteAuthenticationAsync(AuthReqId, request, clientInfo, _expiresIn);

        // Assert
        _storage.Verify(s => s.UpdateAsync(AuthReqId, request, _expiresIn), Times.Once);
        _notificationService.Verify(n => n.SendAsync(_notificationEndpoint, NotificationToken, It.IsAny<IBackChannelNotificationRequest>(), BackchannelTokenDeliveryModes.Ping), Times.Once);

        Assert.Equal(2, callOrder.Count);
        Assert.Equal("update", callOrder[0]);
        Assert.Equal("notify", callOrder[1]);
    }

    /// <summary>
    /// Verifies that when notification endpoint is null (poll mode),
    /// only storage update is performed and no notification is sent.
    /// </summary>
    [Fact]
    public async Task CompleteAuthenticationAsync_PollMode_OnlyUpdatesStorage()
    {
        // Arrange
        var authSession = new AuthSession(UserId, "session_123", DateTimeOffset.UtcNow, "backchannel");
        var context = new AuthorizationContext(ClientId, [Scopes.OpenId], null);
        var request = new BackChannelAuthenticationRequest(new AuthorizedGrant(authSession, context), DateTimeOffset.UtcNow.AddMinutes(5))
        {
            Status = BackChannelAuthenticationStatus.Pending,
            ClientNotificationEndpoint = null,
            ClientNotificationToken = null,
        };

        var clientInfo = new ClientInfo(ClientId)
        {
            BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Poll,
        };

        _storage.Setup(s => s.UpdateAsync(AuthReqId, request, _expiresIn))
            .Returns(Task.CompletedTask);

        var handler = CreatePollModeHandler();

        // Act
        await handler.CompleteAuthenticationAsync(AuthReqId, request, clientInfo, _expiresIn);

        // Assert
        _storage.Verify(s => s.UpdateAsync(AuthReqId, request, _expiresIn), Times.Once);
        _notificationService.Verify(
            n => n.SendAsync(It.IsAny<Uri>(), It.IsAny<string>(), It.IsAny<IBackChannelNotificationRequest>(), It.IsAny<string>()),
            Times.Never);
    }

    /// <summary>
    /// Verifies that when notification token is null (incomplete ping mode configuration),
    /// only storage update is performed and no notification is sent.
    /// </summary>
    [Fact]
    public async Task CompleteAuthenticationAsync_NullToken_OnlyUpdatesStorage()
    {
        // Arrange
        var authSession = new AuthSession(UserId, "session_123", DateTimeOffset.UtcNow, "backchannel");
        var context = new AuthorizationContext(ClientId, [Scopes.OpenId], null);
        var request = new BackChannelAuthenticationRequest(new AuthorizedGrant(authSession, context), DateTimeOffset.UtcNow.AddMinutes(5))
        {
            Status = BackChannelAuthenticationStatus.Pending,
            ClientNotificationEndpoint = _notificationEndpoint,
            ClientNotificationToken = null,
        };

        var clientInfo = new ClientInfo(ClientId)
        {
            BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Ping,
        };

        _storage.Setup(s => s.UpdateAsync(AuthReqId, request, _expiresIn))
            .Returns(Task.CompletedTask);

        var handler = CreatePingModeHandler();

        // Act
        await handler.CompleteAuthenticationAsync(AuthReqId, request, clientInfo, _expiresIn);

        // Assert
        _storage.Verify(s => s.UpdateAsync(AuthReqId, request, _expiresIn), Times.Once);
        _notificationService.Verify(
            n => n.SendAsync(It.IsAny<Uri>(), It.IsAny<string>(), It.IsAny<IBackChannelNotificationRequest>(), It.IsAny<string>()),
            Times.Never);
    }

    /// <summary>
    /// Verifies that when notification endpoint is null but token is present,
    /// only storage update is performed and no notification is sent.
    /// </summary>
    [Fact]
    public async Task CompleteAuthenticationAsync_NullEndpoint_OnlyUpdatesStorage()
    {
        // Arrange
        var authSession = new AuthSession(UserId, "session_123", DateTimeOffset.UtcNow, "backchannel");
        var context = new AuthorizationContext(ClientId, [Scopes.OpenId], null);
        var request = new BackChannelAuthenticationRequest(new AuthorizedGrant(authSession, context), DateTimeOffset.UtcNow.AddMinutes(5))
        {
            Status = BackChannelAuthenticationStatus.Pending,
            ClientNotificationEndpoint = null,
            ClientNotificationToken = NotificationToken,
        };

        var clientInfo = new ClientInfo(ClientId)
        {
            BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Ping,
        };

        _storage.Setup(s => s.UpdateAsync(AuthReqId, request, _expiresIn))
            .Returns(Task.CompletedTask);

        var handler = CreatePingModeHandler();

        // Act
        await handler.CompleteAuthenticationAsync(AuthReqId, request, clientInfo, _expiresIn);

        // Assert
        _storage.Verify(s => s.UpdateAsync(AuthReqId, request, _expiresIn), Times.Once);
        _notificationService.Verify(
            n => n.SendAsync(It.IsAny<Uri>(), It.IsAny<string>(), It.IsAny<IBackChannelNotificationRequest>(), It.IsAny<string>()),
            Times.Never);
    }

    /// <summary>
    /// Verifies that the correct expiration time is passed to storage update.
    /// </summary>
    [Fact]
    public async Task CompleteAuthenticationAsync_PassesCorrectExpirationTime()
    {
        // Arrange
        var customExpiry = TimeSpan.FromMinutes(10);
        var authSession = new AuthSession(UserId, "session_123", DateTimeOffset.UtcNow, "backchannel");
        var context = new AuthorizationContext(ClientId, [Scopes.OpenId], null);
        var request = new BackChannelAuthenticationRequest(new AuthorizedGrant(authSession, context), DateTimeOffset.UtcNow.AddMinutes(5))
        {
            Status = BackChannelAuthenticationStatus.Pending,
        };

        var clientInfo = new ClientInfo(ClientId)
        {
            BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Poll,
        };

        _storage.Setup(s => s.UpdateAsync(AuthReqId, request, customExpiry))
            .Returns(Task.CompletedTask);

        var handler = CreatePollModeHandler();

        // Act
        await handler.CompleteAuthenticationAsync(AuthReqId, request, clientInfo, customExpiry);

        // Assert
        _storage.Verify(s => s.UpdateAsync(AuthReqId, request, customExpiry), Times.Once);
    }

    /// <summary>
    /// Verifies that the correct parameters are passed to the notification service.
    /// </summary>
    [Fact]
    public async Task CompleteAuthenticationAsync_PassesCorrectNotificationParameters()
    {
        // Arrange
        var authSession = new AuthSession(UserId, "session_123", DateTimeOffset.UtcNow, "backchannel");
        var context = new AuthorizationContext(ClientId, [Scopes.OpenId], null);
        var request = new BackChannelAuthenticationRequest(new AuthorizedGrant(authSession, context), DateTimeOffset.UtcNow.AddMinutes(5))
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

        _storage.Setup(s => s.UpdateAsync(AuthReqId, request, _expiresIn))
            .Returns(Task.CompletedTask);

        _notificationService.Setup(n => n.SendAsync(_notificationEndpoint, NotificationToken, It.IsAny<IBackChannelNotificationRequest>(), BackchannelTokenDeliveryModes.Ping))
            .ReturnsAsync(true);

        var handler = CreatePingModeHandler();

        // Act
        await handler.CompleteAuthenticationAsync(AuthReqId, request, clientInfo, _expiresIn);

        // Assert
        _notificationService.Verify(
            n => n.SendAsync(_notificationEndpoint, NotificationToken, It.IsAny<IBackChannelNotificationRequest>(), BackchannelTokenDeliveryModes.Ping),
            Times.Once);
    }

    [Fact]
    public async Task CompleteAuthenticationAsync_PushMode_WithoutAToken_RecordsTheEndpointOnOneLine()
    {
        var authSession = new AuthSession(UserId, "session_123", DateTimeOffset.UtcNow, "backchannel");
        var context = new AuthorizationContext(ClientId, [Scopes.OpenId], null);
        var request = new BackChannelAuthenticationRequest(new AuthorizedGrant(authSession, context), DateTimeOffset.UtcNow.AddMinutes(5))
        {
            Status = BackChannelAuthenticationStatus.Pending,
            ClientNotificationEndpoint = new Uri($"{_notificationEndpoint}?\r\nsecond line"),
        };
        StoredRecordIs(request);
        _storage.Setup(s => s.TryRemoveAsync(AuthReqId)).ReturnsAsync(request);
        var loggers = new RecordingLoggerFactory();

        await CreatePushModeHandler(logger: loggers.CreateLogger<PushModeCompletionHandler>())
            .CompleteAuthenticationAsync(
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

    /// <summary>
    /// Verifies that in push mode, tokens are generated, delivered to the client,
    /// and the request is removed from storage.
    /// </summary>
    [Fact]
    public async Task CompleteAuthenticationAsync_PushMode_GeneratesAndDeliversTokens()
    {
        // Arrange
        var authSession = new AuthSession(UserId, "session_123", DateTimeOffset.UtcNow, "backchannel");
        var context = new AuthorizationContext(ClientId, [Scopes.OpenId], null);
        var request = new BackChannelAuthenticationRequest(new AuthorizedGrant(authSession, context), DateTimeOffset.UtcNow.AddMinutes(5))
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
            TokenTypeIdentifiers.AccessToken);

        _tokenRequestProcessor.Setup(p => p.ProcessAsync(It.IsAny<ValidTokenRequest>()))
            .ReturnsAsync(Result<TokenIssued, OidcError>.Success(tokenIssued));

        _notificationService.Setup(s => s.SendAsync(
                _notificationEndpoint,
                NotificationToken,
                It.IsAny<IBackChannelNotificationRequest>(),
                BackchannelTokenDeliveryModes.Push))
            .ReturnsAsync(true);

        _storage.Setup(s => s.TryRemoveAsync(AuthReqId))
            .ReturnsAsync(request);

        var handler = CreatePushModeHandler();

        // Act
        await handler.CompleteAuthenticationAsync(AuthReqId, request, clientInfo, _expiresIn);

        // Assert
        _tokenRequestProcessor.Verify(p => p.ProcessAsync(It.IsAny<ValidTokenRequest>()), Times.Once);
        _notificationService.Verify(
            s => s.SendAsync(_notificationEndpoint, NotificationToken, It.IsAny<IBackChannelNotificationRequest>(), BackchannelTokenDeliveryModes.Push),
            Times.Once);

        _storage.Verify(s => s.TryRemoveAsync(AuthReqId), Times.Once);
    }

    // Nothing retries a failed push delivery; the first completion took the request, which refuses a second one.
    [Fact]
    public async Task CompleteAuthenticationAsync_PushMode_DeliveryFails_LeavesNothingToCompleteAgain()
    {
        var request = CreateRequest(UserId, null);
        request.ClientNotificationEndpoint = _notificationEndpoint;
        _storage.Setup(s => s.TryRemoveAsync(AuthReqId)).ReturnsAsync(request);

        _tokenRequestProcessor.Setup(p => p.ProcessAsync(It.IsAny<ValidTokenRequest>()))
            .ReturnsAsync((Result<TokenIssued, OidcError>)new TokenIssued(
                new EncodedJsonWebToken(new Jwt.JsonWebToken(), EncodedAccessToken),
                TokenTypes.Bearer,
                TimeSpan.FromHours(1),
                TokenTypeIdentifiers.AccessToken));
        _notificationService.Setup(s => s.SendAsync(
                _notificationEndpoint,
                NotificationToken,
                It.IsAny<IBackChannelNotificationRequest>(),
                BackchannelTokenDeliveryModes.Push))
            .ReturnsAsync(false);

        var handler = CreatePushModeHandler();
        await handler.CompleteAuthenticationAsync(AuthReqId, request, PushClient(), _expiresIn);

        _storage.Verify(s => s.TryRemoveAsync(AuthReqId), Times.Once);
        _storage.Verify(
            s => s.UpdateAsync(It.IsAny<string>(), It.IsAny<BackChannelAuthenticationRequest>(), It.IsAny<TimeSpan>()),
            Times.Never);

        StoredRecordReads(null);
        await Assert.ThrowsAsync<InvalidOperationException>(
            () => handler.CompleteAuthenticationAsync(AuthReqId, request, PushClient(), _expiresIn));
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

        _tokenRequestProcessor.Setup(p => p.ProcessAsync(It.IsAny<ValidTokenRequest>()))
            .ReturnsAsync((Result<TokenIssued, OidcError>)(error));

        _storage.Setup(s => s.UpdateAsync(AuthReqId, request, _expiresIn)).Returns(Task.CompletedTask);

        _storage.Setup(s => s.TryRemoveAsync(AuthReqId)).ReturnsAsync(request);
        NotificationsAreAccepted();

        var handler = CreatePushModeHandler();

        await handler.CompleteAuthenticationAsync(AuthReqId, request, clientInfo, _expiresIn);

        _tokenRequestProcessor.Verify(p => p.ProcessAsync(It.IsAny<ValidTokenRequest>()), Times.Once);
        VerifyPushErrorSent(ErrorCodes.TransactionFailed);
        _storage.Verify(
            s => s.TryRemoveAsync(AuthReqId),
            Times.Once);
    }

    // A refusal by the client's formatter is already logged at its level; any other failure is logged nowhere else.
    [Theory]
    [InlineData(ClientJwtRefusalCause.NoSigningKey, LogLevel.Information)]
    [InlineData(ClientJwtRefusalCause.NoClientEncryptionKey, LogLevel.Information)]
    [InlineData(null, LogLevel.Error)]
    public async Task CompleteAuthenticationAsync_PushMode_TokensNotIssued_AreRecordedWithTheRequest(
        ClientJwtRefusalCause? cause, LogLevel expected)
    {
        var authSession = new AuthSession(UserId, "session_123", DateTimeOffset.UtcNow, "backchannel");
        var context = new AuthorizationContext(ClientId, [Scopes.OpenId], null);
        var request = new BackChannelAuthenticationRequest(new AuthorizedGrant(authSession, context), DateTimeOffset.UtcNow.AddMinutes(5))
        {
            Status = BackChannelAuthenticationStatus.Pending,
            ClientNotificationEndpoint = _notificationEndpoint,
            ClientNotificationToken = NotificationToken,
        };
        var clientInfo = new ClientInfo(ClientId) { BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Push };
        var error = cause is { } named
            ? new ClientJwtRefusal(named, "cannot be signed")
            : new OidcError(ErrorCodes.InvalidRequest, "Token generation failed");
        _tokenRequestProcessor.Setup(p => p.ProcessAsync(It.IsAny<ValidTokenRequest>()))
            .ReturnsAsync(Result<TokenIssued, OidcError>.Failure(error));
        StoredRecordIs(request);
        _storage.Setup(s => s.TryRemoveAsync(AuthReqId)).ReturnsAsync(request);
        NotificationsAreAccepted();
        var loggers = new RecordingLoggerFactory();

        await CreatePushModeHandler(logger: loggers.CreateLogger<PushModeCompletionHandler>())
            .CompleteAuthenticationAsync(AuthReqId, request, clientInfo, _expiresIn);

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
        _tokenRequestProcessor.Setup(p => p.ProcessAsync(It.IsAny<ValidTokenRequest>())).ThrowsAsync(fault);
        _storage.Setup(s => s.TryRemoveAsync(AuthReqId)).ReturnsAsync(request);
        NotificationsAreAccepted();

        var logger = new Mock<ILogger<PushModeCompletionHandler>>();
        // [LoggerMessage] gates each call on IsEnabled, which a loose mock answers false
        logger.Setup(l => l.IsEnabled(It.IsAny<LogLevel>())).Returns(true);

        var thrown = await Assert.ThrowsAsync<InvalidOperationException>(() => CreatePushModeHandler(logger: logger.Object)
            .CompleteAuthenticationAsync(AuthReqId, request, clientInfo, _expiresIn));

        Assert.Same(fault, thrown);
        _tokenRequestProcessor.Verify(p => p.ProcessAsync(It.IsAny<ValidTokenRequest>()), Times.Once);
        VerifyPushErrorSent(ErrorCodes.TransactionFailed);
        _storage.Verify(s => s.TryRemoveAsync(AuthReqId), Times.Once);
        logger.Verify(
            l => l.Log(
                LogLevel.Error,
                It.Is<EventId>(id => id.Id == LogEvents.Device.PushModeCompletionHandler.TokenIssuanceFaulted),
                It.IsAny<It.IsAnyType>(),
                fault,
                It.IsAny<Func<It.IsAnyType, Exception?, string>>()),
            Times.Once);
    }

    /// <summary>
    /// Push REMOVES a misconfigured request rather than marking it Denied, and this holds the ENDPOINT
    /// clause of the check.
    /// </summary>
    /// <remarks>
    /// The guard is two clauses, so it takes two fixtures: this one supplies the token and omits the
    /// endpoint, <c>PushMode_MissingToken_RemovesRequest</c> does the reverse. Blinding either clause
    /// kills exactly one of them.
    ///
    /// Why removal: a push client never comes to the token endpoint, so a status it will never read is an
    /// orphan sitting in storage until it expires.
    /// </remarks>
    [Fact]
    public async Task CompleteAuthenticationAsync_PushMode_MissingEndpoint_RemovesRequest()
    {
        var authSession = new AuthSession(UserId, "session_123", DateTimeOffset.UtcNow, "backchannel");
        var context = new AuthorizationContext(ClientId, [Scopes.OpenId], null);
        var request = new BackChannelAuthenticationRequest(
            new AuthorizedGrant(authSession, context), DateTimeOffset.UtcNow.AddMinutes(5))
        {
            Status = BackChannelAuthenticationStatus.Pending,
            ClientNotificationEndpoint = null,
            ClientNotificationToken = NotificationToken,
        };

        var clientInfo = new ClientInfo(ClientId)
        {
            BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Push,
        };

        _storage.Setup(s => s.TryRemoveAsync(AuthReqId)).ReturnsAsync(request);

        await CreatePushModeHandler().CompleteAuthenticationAsync(AuthReqId, request, clientInfo, _expiresIn);

        _storage.Verify(s => s.TryRemoveAsync(AuthReqId), Times.AtLeastOnce);

        // The half that separates this from ping, and the reason the override exists.
        _storage.Verify(
            s => s.UpdateAsync(It.IsAny<string>(), It.IsAny<BackChannelAuthenticationRequest>(), It.IsAny<TimeSpan>()),
            Times.Never);

        // Nothing is minted or delivered for a client that cannot be reached.
        _tokenRequestProcessor.Verify(p => p.ProcessAsync(It.IsAny<ValidTokenRequest>()), Times.Never);
        _notificationService.Verify(
            s => s.SendAsync(It.IsAny<Uri>(), It.IsAny<string>(), It.IsAny<IBackChannelNotificationRequest>(), It.IsAny<string>()),
            Times.Never);
    }

    /// <summary>
    /// The other clause: the endpoint is registered and the token is not, which push must also refuse.
    /// </summary>
    /// <remarks>
    /// Without this, blinding the token half of the guard kills only a PING test - push would carry a
    /// divergent check that drops the token and ship green.
    /// </remarks>
    [Fact]
    public async Task CompleteAuthenticationAsync_PushMode_MissingToken_RemovesRequest()
    {
        var authSession = new AuthSession(UserId, "session_123", DateTimeOffset.UtcNow, "backchannel");
        var context = new AuthorizationContext(ClientId, [Scopes.OpenId], null);
        var request = new BackChannelAuthenticationRequest(
            new AuthorizedGrant(authSession, context), DateTimeOffset.UtcNow.AddMinutes(5))
        {
            Status = BackChannelAuthenticationStatus.Pending,
            ClientNotificationEndpoint = new Uri("https://client.example/ciba"),
            ClientNotificationToken = null,
        };

        var clientInfo = new ClientInfo(ClientId)
        {
            BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Push,
        };

        _storage.Setup(s => s.TryRemoveAsync(AuthReqId)).ReturnsAsync(request);

        await CreatePushModeHandler().CompleteAuthenticationAsync(AuthReqId, request, clientInfo, _expiresIn);

        _storage.Verify(s => s.TryRemoveAsync(AuthReqId), Times.AtLeastOnce);
        _storage.Verify(
            s => s.UpdateAsync(It.IsAny<string>(), It.IsAny<BackChannelAuthenticationRequest>(), It.IsAny<TimeSpan>()),
            Times.Never);

        _tokenRequestProcessor.Verify(p => p.ProcessAsync(It.IsAny<ValidTokenRequest>()), Times.Never);
        _notificationService.Verify(
            s => s.SendAsync(It.IsAny<Uri>(), It.IsAny<string>(), It.IsAny<IBackChannelNotificationRequest>(), It.IsAny<string>()),
            Times.Never);
    }

    /// <summary>
    /// Verifies that when the client notification endpoint is missing, PING mode treats it as a
    /// configuration error and marks the request Denied.
    /// </summary>
    /// <remarks>
    /// Ping, not push: this builds the ping handler, and push removes instead of denying - the two
    /// tests above are its clauses.
    /// </remarks>
    [Fact]
    public async Task CompleteAuthenticationAsync_PingMode_MissingEndpoint_SetsStatusToDenied()
    {
        // Arrange
        var authSession = new AuthSession(UserId, "session_123", DateTimeOffset.UtcNow, "backchannel");
        var context = new AuthorizationContext(ClientId, [Scopes.OpenId], null);
        var request = new BackChannelAuthenticationRequest(new AuthorizedGrant(authSession, context), DateTimeOffset.UtcNow.AddMinutes(5))
        {
            Status = BackChannelAuthenticationStatus.Pending,
            ClientNotificationEndpoint = null,
            ClientNotificationToken = NotificationToken,
        };

        var clientInfo = new ClientInfo(ClientId)
        {
            BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Ping,
        };

        _storage.Setup(s => s.UpdateAsync(AuthReqId, It.IsAny<BackChannelAuthenticationRequest>(), _expiresIn))
            .Returns(Task.CompletedTask);

        var handler = CreatePingModeHandler();

        // Act
        await handler.CompleteAuthenticationAsync(AuthReqId, request, clientInfo, _expiresIn);

        // Assert
        _storage.Verify(
            s => s.UpdateAsync(AuthReqId, It.Is<BackChannelAuthenticationRequest>(r => r.Status == BackChannelAuthenticationStatus.Denied), _expiresIn),
            Times.Once);
        _notificationService.Verify(
            s => s.SendAsync(It.IsAny<Uri>(), It.IsAny<string>(), It.IsAny<IBackChannelNotificationRequest>(), It.IsAny<string>()),
            Times.Never);
        _tokenRequestProcessor.Verify(p => p.ProcessAsync(It.IsAny<ValidTokenRequest>()), Times.Never);
    }

    /// <summary>
    /// A session belonging to somebody other than the end user the request named is refused, and nothing is
    /// delivered.
    /// </summary>
    /// <remarks>
    /// The end user authenticates out of band, so this is the first moment there is anybody to judge and the
    /// last before delivery. A poll-mode client learns the outcome by polling, which is why the request is
    /// left behind as denied rather than removed.
    /// </remarks>
    [Fact]
    public async Task CompleteAuthenticationAsync_WhenAuthenticatedUserIsNotTheOneRequested_DeniesAndDoesNotDeliver()
    {
        var request = CreateRequest("somebody-else", requested: UserId);
        _storage
            .Setup(s => s.UpdateAsync(AuthReqId, request, _expiresIn))
            .Returns(Task.CompletedTask);

        await CreatePollModeHandler().CompleteAuthenticationAsync(
            AuthReqId, request, PollClient(), _expiresIn);

        Assert.Equal(BackChannelAuthenticationStatus.Denied, request.Status);
        _storage.Verify(s => s.UpdateAsync(AuthReqId, request, _expiresIn), Times.Once);
    }

    /// <summary>
    /// A poll-mode refusal wakes whoever is waiting, exactly as an approval does.
    /// </summary>
    /// <remarks>
    /// The property is not "these call sites signal" - a list of call sites is complete until the next
    /// handler is added. It is that every transition out of Pending this handler performs reaches the
    /// notifier. Without it a request the end user rejected in a second answers only when the waiter's
    /// long-poll window runs out, while the identical request they approved answers at once.
    /// <para>
    /// The approval half is the row below, and the two of them together are what make the property
    /// structural rather than a habit: a first version of this change wrote only this one, and deleting
    /// the notification from the approval path left the whole suite green.
    /// </para>
    /// <para>
    /// What neither row covers, because the library does not do it: a status the HOST writes to storage
    /// itself - the denial pattern documented on <see cref="IUserDeviceAuthenticationHandler"/> is one -
    /// reaches nothing here, and expiry is not an event at all. Both are said on the notifier's own
    /// contract rather than implied by a test that cannot reach them.
    /// </para>
    /// </remarks>
    [Fact]
    public async Task CompleteAuthenticationAsync_PollMode_WhenRefused_NotifiesWaiters()
    {
        var notifier = new Mock<IBackChannelLongPollingService>(MockBehavior.Strict);
        notifier
            .Setup(n => n.NotifyStatusChangeAsync(AuthReqId, BackChannelAuthenticationStatus.Denied))
            .Returns(Task.CompletedTask);

        var request = CreateRequest("somebody-else", requested: UserId);
        _storage
            .Setup(s => s.UpdateAsync(AuthReqId, request, _expiresIn))
            .Returns(Task.CompletedTask);

        var handler = new PollModeCompletionHandler(
            Mock.Of<ILogger<PollModeCompletionHandler>>(), _storage.Object, PublicSubjects(), notifier.Object);

        await handler.CompleteAuthenticationAsync(AuthReqId, request, PollClient(), _expiresIn);

        Assert.Equal(BackChannelAuthenticationStatus.Denied, request.Status);
        notifier.Verify(
            n => n.NotifyStatusChangeAsync(AuthReqId, BackChannelAuthenticationStatus.Denied), Times.Once);
    }

    /// <summary>
    /// An approval wakes whoever is waiting, in poll mode and in ping mode alike.
    /// </summary>
    /// <remarks>
    /// Ping is here because a ping client polls the token endpoint like any other, and the long-poll gate
    /// does not read the delivery mode - so one that polls before its notification arrives waits, and
    /// used to wait out its whole window whatever the end user did. Push needs no row: its token endpoint
    /// refuses the client outright, so no push client is ever a waiter.
    /// </remarks>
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
            // Without an endpoint to notify, ping refuses before it ever stores an approval, and the row
            // would then be measuring the denial path the row above already holds.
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
            .Setup(s => s.UpdateAsync(AuthReqId, request, _expiresIn))
            .Returns(Task.CompletedTask);
        AuthenticationCompletionHandler handler = isPing
            ? new PingModeCompletionHandler(
                Mock.Of<ILogger<PingModeCompletionHandler>>(), _storage.Object, PublicSubjects(),
                _notificationService.Object, notifier.Object)
            : new PollModeCompletionHandler(
                Mock.Of<ILogger<PollModeCompletionHandler>>(), _storage.Object, PublicSubjects(),
                notifier.Object);

        await handler.CompleteAuthenticationAsync(
            AuthReqId, request, isPing ? PingClient() : PollClient(), _expiresIn);

        Assert.Equal(BackChannelAuthenticationStatus.Authenticated, request.Status);
        notifier.Verify(
            n => n.NotifyStatusChangeAsync(AuthReqId, BackChannelAuthenticationStatus.Authenticated),
            Times.Once);
    }

    // Delivery would succeed, so only the refusal keeps the tokens back. Without an endpoint the delivery path
    // removes the request too, and the row would pass without the subject check.
    [Fact]
    public async Task CompleteAuthenticationAsync_PushMode_WhenAuthenticatedUserIsNotTheOneRequested_RemovesTheRequest()
    {
        var request = CreateRequest("somebody-else", requested: UserId);
        request.ClientNotificationEndpoint = _notificationEndpoint;

        _tokenRequestProcessor.Setup(p => p.ProcessAsync(It.IsAny<ValidTokenRequest>()))
            .ReturnsAsync((Result<TokenIssued, OidcError>)new TokenIssued(
                new EncodedJsonWebToken(new Jwt.JsonWebToken(), EncodedAccessToken),
                TokenTypes.Bearer,
                TimeSpan.FromHours(1),
                TokenTypeIdentifiers.AccessToken));
        _notificationService
            .Setup(s => s.SendAsync(
                It.IsAny<Uri>(),
                It.IsAny<string>(),
                It.IsAny<IBackChannelNotificationRequest>(),
                It.IsAny<string>()))
            .ReturnsAsync(true);
        _storage.Setup(s => s.UpdateAsync(AuthReqId, request, _expiresIn)).Returns(Task.CompletedTask);
        _storage
            .Setup(s => s.TryRemoveAsync(AuthReqId))
            .ReturnsAsync(request);

        await CreatePushModeHandler().CompleteAuthenticationAsync(
            AuthReqId, request, PushClient(), _expiresIn);

        _storage.Verify(s => s.TryRemoveAsync(AuthReqId), Times.AtLeastOnce);
        _tokenRequestProcessor.Verify(p => p.ProcessAsync(It.IsAny<ValidTokenRequest>()), Times.Never);
        VerifyPushErrorSent(ErrorCodes.AccessDenied);
    }

    [Fact]
    public async Task CompleteAuthenticationAsync_PushHandlerOverridingHowARequestIsPutAway_IsAsked()
    {
        var request = CreateRequest("somebody-else", requested: UserId);
        request.ClientNotificationEndpoint = _notificationEndpoint;
        NotificationsAreAccepted();
        _storage.Setup(s => s.TryRemoveAsync(AuthReqId)).ReturnsAsync(request);

        var handler = new RecordingPushModeHandler(
            Mock.Of<ILogger<PushModeCompletionHandler>>(), _storage.Object, PublicSubjects(),
            _notificationService.Object, _tokenRequestProcessor.Object, StubAuthorizationDetailsPolicy.Accepting);
        await handler.CompleteAuthenticationAsync(AuthReqId, request, PushClient(), _expiresIn);

        Assert.Equal([AuthReqId], handler.PutAway);
        VerifyPushErrorSent(ErrorCodes.AccessDenied);
    }

    [Fact]
    public async Task CompleteAuthenticationAsync_PushHandlerOverridingHowARequestIsPutAway_IsAskedWithoutAnEndpoint()
    {
        var request = CreateRequest(UserId, requested: null);
        _storage.Setup(s => s.TryRemoveAsync(AuthReqId)).ReturnsAsync(request);

        var handler = new RecordingPushModeHandler(
            Mock.Of<ILogger<PushModeCompletionHandler>>(), _storage.Object, PublicSubjects(),
            _notificationService.Object, _tokenRequestProcessor.Object, StubAuthorizationDetailsPolicy.Accepting);
        await handler.CompleteAuthenticationAsync(AuthReqId, request, PushClient(), _expiresIn);

        Assert.Equal([AuthReqId], handler.PutAway);
        _notificationService.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(LaterRefusal.AuthorizationDetails, ErrorCodes.AccessDenied)]
    [InlineData(LaterRefusal.Revocation, ErrorCodes.AccessDenied)]
    [InlineData(LaterRefusal.SecurityProfile, ErrorCodes.TransactionFailed)]
    [InlineData(LaterRefusal.MovedEndpoint, ErrorCodes.TransactionFailed)]
    public async Task CompleteAuthenticationAsync_PushHandlerOverridingHowARequestIsPutAway_IsAskedForARefusalAfterTheTake(
        LaterRefusal reason, string error)
    {
        var request = CreateRequestWithAuthorizationDetails(
            requestedTypes: ["payment_initiation"],
            grantedTypes: ["payment_initiation"],
            deliverable: true);
        NotificationsAreAccepted();
        _storage.Setup(s => s.TryRemoveAsync(AuthReqId)).ReturnsAsync(request);

        var client = PushClient();
        if (reason == LaterRefusal.SecurityProfile)
            client.SecurityProfile = ClientSecurityProfile.Fapi2;
        if (reason == LaterRefusal.MovedEndpoint)
        {
            client.BackChannelClientNotificationEndpoint = new Uri("https://app.b.example/notify");
            client.SubjectType = SubjectTypes.Pairwise;
            client.SectorIdentifier = "app.b.example";
        }

        var handler = new RecordingPushModeHandler(
            Mock.Of<ILogger<PushModeCompletionHandler>>(), _storage.Object, PublicSubjects(),
            _notificationService.Object, _tokenRequestProcessor.Object,
            reason == LaterRefusal.AuthorizationDetails
                ? StubAuthorizationDetailsPolicy.Refusing("over the ceiling")
                : StubAuthorizationDetailsPolicy.Accepting,
            Cutoffs(sessionRefused: reason == LaterRefusal.Revocation))
        {
            Refusing = () => Assert.Empty(_notificationService.Invocations),
        };
        await handler.CompleteAuthenticationAsync(AuthReqId, request, client, _expiresIn);

        Assert.Equal([AuthReqId], handler.PutAway);
        VerifyPushErrorSent(error);
        _tokenRequestProcessor.VerifyNoOtherCalls();
    }

    /// <summary>
    /// The request is taken when a host's own step runs, so the client is told of the refusal though the step fails.
    /// </summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task CompleteAuthenticationAsync_PushHandlerWhoseOwnStepThrows_SendsTheErrorAndRethrows(bool anotherEndUser)
    {
        var request = anotherEndUser
            ? CreateRequest("somebody-else", requested: UserId)
            : CreateRequestWithAuthorizationDetails(
                requestedTypes: ["payment_initiation"], grantedTypes: ["payment_initiation"], deliverable: true);
        request.ClientNotificationEndpoint = _notificationEndpoint;
        NotificationsAreAccepted();
        _storage.Setup(s => s.TryRemoveAsync(AuthReqId)).ReturnsAsync(request);

        var fault = new InvalidOperationException("the audit store is unavailable");
        var handler = new RecordingPushModeHandler(
            Mock.Of<ILogger<PushModeCompletionHandler>>(), _storage.Object, PublicSubjects(),
            _notificationService.Object, _tokenRequestProcessor.Object,
            StubAuthorizationDetailsPolicy.Refusing("over the ceiling"))
        {
            Refusing = () => throw fault,
        };
        var thrown = await Assert.ThrowsAsync<InvalidOperationException>(
            () => handler.CompleteAuthenticationAsync(AuthReqId, request, PushClient(), _expiresIn));

        Assert.Same(fault, thrown);
        VerifyPushErrorSent(ErrorCodes.AccessDenied);
    }

    public enum LaterRefusal
    {
        AuthorizationDetails,
        Revocation,
        SecurityProfile,
        MovedEndpoint,
    }

    private sealed class RecordingPushModeHandler(
        ILogger<PushModeCompletionHandler> logger,
        IBackChannelRequestStorage storage,
        ISubjectTypeConverter subjectTypeConverter,
        INotificationDeliveryService notificationService,
        ITokenRequestProcessor tokenRequestProcessor,
        IAuthorizationDetailsPolicy authorizationDetailsPolicy,
        IRevocationCutoffChecker? cutoffs = null)
        : PushModeCompletionHandler(
            logger, storage, subjectTypeConverter, notificationService, tokenRequestProcessor,
            authorizationDetailsPolicy, cutoffs)
    {
        public List<string> PutAway { get; } = [];

        public Action? Refusing { get; init; }

        protected override Task RefuseAsync(
            string authenticationRequestId, BackChannelAuthenticationRequest request, TimeSpan expiresIn)
        {
            PutAway.Add(authenticationRequestId);
            Refusing?.Invoke();
            return base.RefuseAsync(authenticationRequestId, request, expiresIn);
        }
    }

    // A ping client may poll anyway, so the request is kept denied (access_denied, not expired_token) and pinged:
    // CIBA Core 1.0 section 10.2 sends the ping after a failed authentication too.
    [Fact]
    public async Task CompleteAuthenticationAsync_PingMode_WhenAuthenticatedUserIsNotTheOneRequested_Denies()
    {
        var request = CreateRequest("somebody-else", requested: UserId);
        request.ClientNotificationEndpoint = _notificationEndpoint;
        var order = new List<string>();
        _notificationService
            .Setup(s => s.SendAsync(
                It.IsAny<Uri>(),
                It.IsAny<string>(),
                It.IsAny<IBackChannelNotificationRequest>(),
                It.IsAny<string>()))
            .Callback(() => order.Add("pinged"))
            .ReturnsAsync(true);
        _storage
            .Setup(s => s.UpdateAsync(AuthReqId, request, _expiresIn))
            .Callback(() => order.Add("denied"))
            .Returns(Task.CompletedTask);

        await CreatePingModeHandler().CompleteAuthenticationAsync(
            AuthReqId, request, PingClient(), _expiresIn);

        Assert.Equal(BackChannelAuthenticationStatus.Denied, request.Status);
        Assert.Equal(["denied", "pinged"], order);
        _storage.Verify(s => s.TryRemoveAsync(It.IsAny<string>()), Times.Never);
        _notificationService.Verify(
            n => n.SendAsync(
                _notificationEndpoint,
                NotificationToken,
                It.Is<IBackChannelNotificationRequest>(
                    payload => payload is BackChannelPingNotificationRequest && payload.AuthenticationRequestId == AuthReqId),
                BackchannelTokenDeliveryModes.Ping),
            Times.Once);
    }

    // Nowhere to send the ping: the denial is still there for a poll to read.
    [Fact]
    public async Task CompleteAuthenticationAsync_PingMode_RefusedWithoutAnEndpoint_IsDeniedAndNotPinged()
    {
        var request = CreateRequest("somebody-else", requested: UserId);
        request.ClientNotificationEndpoint = null;
        _storage
            .Setup(s => s.UpdateAsync(AuthReqId, request, _expiresIn))
            .Returns(Task.CompletedTask);

        await CreatePingModeHandler().CompleteAuthenticationAsync(
            AuthReqId, request, PingClient(), _expiresIn);

        Assert.Equal(BackChannelAuthenticationStatus.Denied, request.Status);
        _notificationService.VerifyNoOtherCalls();
    }

    /// <summary>
    /// A request that named nobody is completed whoever authenticated.
    /// </summary>
    /// <remarks>
    /// The control for the two cases above, and the guard against turning an optional parameter into a
    /// requirement: a request identifying the end user by <c>login_hint</c> alone leaves nothing to compare.
    /// </remarks>
    [Fact]
    public async Task CompleteAuthenticationAsync_WhenTheRequestNamedNobody_Completes()
    {
        var request = CreateRequest("anybody", requested: null);
        _storage
            .Setup(s => s.UpdateAsync(AuthReqId, request, _expiresIn))
            .Returns(Task.CompletedTask);

        await CreatePollModeHandler().CompleteAuthenticationAsync(
            AuthReqId, request, PollClient(), _expiresIn);

        Assert.Equal(BackChannelAuthenticationStatus.Authenticated, request.Status);
    }

    /// <summary>
    /// An end user who authenticated at a level the request's essential <c>acr</c> does not accept is
    /// refused, and one who authenticated at an accepted level completes.
    /// </summary>
    /// <remarks>
    /// OpenID Connect Core 1.0 Section 5.5.1.1 treats an essential <c>acr</c> that cannot be met as a
    /// failed authentication attempt. The level exists only once the host completes with the session the
    /// end user produced, so this is the first moment it can be judged. The accepted row is the control:
    /// both rows differ only in the session's level.
    /// </remarks>
    [Theory]
    [InlineData(StrongLevel, BackChannelAuthenticationStatus.Authenticated)]
    [InlineData(WeakLevel, BackChannelAuthenticationStatus.Denied)]
    [InlineData(null, BackChannelAuthenticationStatus.Denied)]
    public async Task CompleteAuthenticationAsync_JudgesTheLevelAgainstAnEssentialAcr(
        string? authenticatedLevel,
        BackChannelAuthenticationStatus expected)
    {
        var request = CreateRequestRequiring(StrongLevel, authenticatedLevel);
        StoredRecordIs(request);
        _storage
            .Setup(s => s.UpdateAsync(AuthReqId, request, _expiresIn))
            .Returns(Task.CompletedTask);

        await CreatePollModeHandler().CompleteAuthenticationAsync(
            AuthReqId, request, PollClient(), _expiresIn);

        Assert.Equal(expected, request.Status);
    }

    /// <summary>
    /// A host that answers with a record of its own - the grant's context built afresh and nothing else
    /// carried over - does not erase the level the request required.
    /// </summary>
    /// <remarks>
    /// The contract tells a host to replace the context when the end user approved part of the request, and
    /// a context built with a constructor carries no <c>claims</c> at all. The requirement is read from the
    /// STORED record, so what the host hands back cannot move it.
    /// </remarks>
    [Fact]
    public async Task CompleteAuthenticationAsync_WhenTheHostRebuildsTheRecord_StillJudgesTheRequiredLevel()
    {
        var stored = CreateRequestRequiring(StrongLevel, null);
        stored.RequiredAuthContextClassRefs = [StrongLevel];
        StoredRecordIs(stored);

        var answered = stored with
        {
            AuthorizedGrant = new AuthorizedGrant(
                new AuthSession(UserId, "session_1", DateTimeOffset.UnixEpoch, "test") { AuthContextClassRef = WeakLevel },
                new AuthorizationContext(ClientId, [Scopes.OpenId], null)),
            RequiredAuthContextClassRefs = null,
        };
        _storage
            .Setup(s => s.UpdateAsync(AuthReqId, answered, _expiresIn))
            .Returns(Task.CompletedTask);

        await CreatePollModeHandler().CompleteAuthenticationAsync(
            AuthReqId, answered, PollClient(), _expiresIn);

        Assert.Equal(BackChannelAuthenticationStatus.Denied, answered.Status);
    }

    /// <summary>
    /// The levels recorded when the request arrived decide, when the stored grant no longer carries the
    /// requirement in its <c>claims</c>.
    /// </summary>
    [Fact]
    public async Task CompleteAuthenticationAsync_JudgesTheRecordedLevelWhenTheGrantCarriesNone()
    {
        var request = new BackChannelAuthenticationRequest(
            new AuthorizedGrant(
                new AuthSession(UserId, "session_1", DateTimeOffset.UnixEpoch, "test") { AuthContextClassRef = WeakLevel },
                new AuthorizationContext(ClientId, [Scopes.OpenId], null)),
            StillPendingUntil)
        {
            ClientNotificationToken = NotificationToken,
            RequiredAuthContextClassRefs = [StrongLevel],
        };
        StoredRecordIs(request);
        _storage
            .Setup(s => s.UpdateAsync(AuthReqId, request, _expiresIn))
            .Returns(Task.CompletedTask);

        await CreatePollModeHandler().CompleteAuthenticationAsync(
            AuthReqId, request, PollClient(), _expiresIn);

        Assert.Equal(BackChannelAuthenticationStatus.Denied, request.Status);
    }

    /// <summary>
    /// What the request recorded when it arrived - whom it named, the authorization_details it asked for and
    /// the levels it required - is taken from the stored record, both to judge the answer and onto the record
    /// completion writes back, whatever the host's copy carries.
    /// </summary>
    /// <remarks>
    /// A host answers with a record of its own, and one it builds with a constructor carries none of the
    /// three. Judged against that copy, every check would pass for want of anything to compare; written back
    /// as it is, the record the token endpoint later reads would have lost them too, and the check made there
    /// for a host writing storage directly would compare against nothing.
    /// </remarks>
    [Fact]
    public async Task CompleteAuthenticationAsync_WritesBackWhatTheStoredRequestRecorded()
    {
        var stored = StoredRequestRecordingEverything();
        StoredRecordIs(stored);

        var answered = HostCopyCarryingNothing(stored, UserId, StrongLevel);
        BackChannelAuthenticationRequest? written = null;
        _storage
            .Setup(s => s.UpdateAsync(AuthReqId, It.IsAny<BackChannelAuthenticationRequest>(), _expiresIn))
            .Callback((string _, BackChannelAuthenticationRequest record, TimeSpan _) => written = record)
            .Returns(Task.CompletedTask);

        await CreatePollModeHandler().CompleteAuthenticationAsync(
            AuthReqId, answered, PollClient(), _expiresIn);

        Assert.NotNull(written);
        Assert.Equal(BackChannelAuthenticationStatus.Authenticated, written.Status);
        Assert.Equal(stored.RequestedSubjects, written.RequestedSubjects);
        Assert.Equal(stored.RequiredAuthContextClassRefs, written.RequiredAuthContextClassRefs);
        Assert.Equal(stored.RequestedAuthorizationDetails!.ToJsonString(), written.RequestedAuthorizationDetails!.ToJsonString());
    }

    /// <summary>
    /// Each of the three is judged from the stored record when the host's copy carries none of them: an
    /// answer from somebody else, at another level, or carrying authorization_details nobody asked for.
    /// </summary>
    [Theory]
    [InlineData("somebody-else", StrongLevel, false)]
    [InlineData(UserId, WeakLevel, false)]
    [InlineData(UserId, StrongLevel, true)]
    public async Task CompleteAuthenticationAsync_JudgesWhatTheStoredRequestRecorded(
        string answeredBy, string level, bool widened)
    {
        var stored = StoredRequestRecordingEverything();
        StoredRecordIs(stored);

        var answered = HostCopyCarryingNothing(stored, answeredBy, level);
        if (widened)
        {
            answered = answered with
            {
                AuthorizedGrant = answered.AuthorizedGrant with
                {
                    Context = answered.AuthorizedGrant.Context with { AuthorizationDetails = Details(["account_information"]) },
                },
            };
        }

        _storage
            .Setup(s => s.UpdateAsync(AuthReqId, answered, _expiresIn))
            .Returns(Task.CompletedTask);

        await CreatePollModeHandler().CompleteAuthenticationAsync(
            AuthReqId, answered, PollClient(), _expiresIn);

        Assert.Equal(BackChannelAuthenticationStatus.Denied, answered.Status);
    }

    /// <summary>
    /// A request stored before the levels were recorded has them read from its grant at completion, and
    /// the record written back carries them, so the token endpoint no longer depends on the grant the host
    /// handed in.
    /// </summary>
    [Fact]
    public async Task CompleteAuthenticationAsync_RecordsTheLevelsOfARequestStoredWithoutThem()
    {
        var stored = CreateRequestRequiring(StrongLevel, null);
        StoredRecordIs(stored);

        var answered = HostCopyCarryingNothing(stored, UserId, StrongLevel);
        _storage
            .Setup(s => s.UpdateAsync(AuthReqId, answered, _expiresIn))
            .Returns(Task.CompletedTask);

        await CreatePollModeHandler().CompleteAuthenticationAsync(
            AuthReqId, answered, PollClient(), _expiresIn);

        Assert.Equal(BackChannelAuthenticationStatus.Authenticated, answered.Status);
        Assert.Equal([StrongLevel], Assert.IsType<string[]>(answered.RequiredAuthContextClassRefs));
    }

    /// <summary>
    /// A ping is sent to the endpoint, with the token, the stored request recorded - not to whatever the
    /// host's copy carries, including nothing at all.
    /// </summary>
    [Theory]
    [InlineData(null, null)]
    [InlineData("https://elsewhere.example.com/notify", "another-token")]
    public async Task CompleteAuthenticationAsync_PingsWhereTheStoredRequestSaid(string? hostEndpoint, string? hostToken)
    {
        var stored = CreateRequestRequiring(StrongLevel, null);
        stored.ClientNotificationEndpoint = _notificationEndpoint;
        StoredRecordIs(stored);

        var answered = HostCopyCarryingNothing(stored, UserId, StrongLevel);
        answered.ClientNotificationEndpoint = hostEndpoint is null ? null : new Uri(hostEndpoint);
        answered.ClientNotificationToken = hostToken;

        _storage
            .Setup(s => s.UpdateAsync(AuthReqId, answered, _expiresIn))
            .Returns(Task.CompletedTask);
        _notificationService
            .Setup(s => s.SendAsync(
                It.IsAny<Uri>(),
                It.IsAny<string>(),
                It.IsAny<IBackChannelNotificationRequest>(),
                It.IsAny<string>()))
            .ReturnsAsync(true);

        await CreatePingModeHandler().CompleteAuthenticationAsync(
            AuthReqId, answered, PingClient(), _expiresIn);

        Assert.Equal(BackChannelAuthenticationStatus.Authenticated, answered.Status);
        _notificationService.Verify(
            s => s.SendAsync(
                _notificationEndpoint,
                NotificationToken,
                It.IsAny<IBackChannelNotificationRequest>(),
                BackchannelTokenDeliveryModes.Ping),
            Times.Once);
    }

    /// <summary>
    /// A grant the host wrote for another client than the one the request came from is refused: tokens are
    /// minted for the client named on the grant, and that has to be the one that asked. The denial written
    /// back is the stored record's, so the client that asked reads access_denied when it polls.
    /// </summary>
    [Fact]
    public async Task CompleteAuthenticationAsync_WhenTheGrantNamesAnotherClient_Denies()
    {
        var stored = CreateRequestRequiring(StrongLevel, null);
        StoredRecordIs(stored);

        var answered = stored with
        {
            AuthorizedGrant = new AuthorizedGrant(
                new AuthSession(UserId, "session_1", DateTimeOffset.UnixEpoch, "test") { AuthContextClassRef = StrongLevel },
                stored.AuthorizedGrant.Context with { ClientId = "another-client" }),
        };
        BackChannelAuthenticationRequest? written = null;
        _storage
            .Setup(s => s.UpdateAsync(AuthReqId, It.IsAny<BackChannelAuthenticationRequest>(), _expiresIn))
            .Callback((string _, BackChannelAuthenticationRequest record, TimeSpan _) => written = record)
            .Returns(Task.CompletedTask);

        await CreatePollModeHandler().CompleteAuthenticationAsync(
            AuthReqId, answered, PollClient(), _expiresIn);

        Assert.NotNull(written);
        Assert.Equal(BackChannelAuthenticationStatus.Denied, written.Status);
        Assert.Equal(ClientId, written.AuthorizedGrant.Context.ClientId);
    }

    private static BackChannelAuthenticationRequest StoredRequestRecordingEverything()
    {
        var stored = CreateRequestRequiring(StrongLevel, null);
        stored.RequestedSubjects = [UserId];
        stored.RequestedAuthorizationDetails = Details(["payment_initiation"]);
        stored.RequiredAuthContextClassRefs = [StrongLevel];
        return stored;
    }

    /// <summary>
    /// The record a host builds for itself: a fresh context, and nothing the request recorded carried over.
    /// </summary>
    private static BackChannelAuthenticationRequest HostCopyCarryingNothing(
        BackChannelAuthenticationRequest stored, string answeredBy, string level) =>
        new(
            new AuthorizedGrant(
                new AuthSession(answeredBy, "session_1", DateTimeOffset.UnixEpoch, "test") { AuthContextClassRef = level },
                new AuthorizationContext(ClientId, [Scopes.OpenId], null)),
            stored.ExpiresAt)
        {
            ClientNotificationToken = NotificationToken,
        };

    private void StoredRecordIs(BackChannelAuthenticationRequest stored)
        => _storage.Setup(s => s.TryGetAsync(It.IsAny<string>())).ReturnsAsync(stored);

    // Minting and delivery would both succeed, so only the refusal can keep the tokens from the client.
    [Fact]
    public async Task CompleteAuthenticationAsync_PushMode_WhenTheEssentialAcrIsUnmet_RemovesTheRequest()
    {
        var request = CreateRequestRequiring(StrongLevel, WeakLevel);
        request.ClientNotificationEndpoint = _notificationEndpoint;
        StoredRecordIs(request);

        _tokenRequestProcessor.Setup(p => p.ProcessAsync(It.IsAny<ValidTokenRequest>()))
            .ReturnsAsync((Result<TokenIssued, OidcError>)new TokenIssued(
                new EncodedJsonWebToken(new Jwt.JsonWebToken(), EncodedAccessToken),
                TokenTypes.Bearer,
                TimeSpan.FromHours(1),
                TokenTypeIdentifiers.AccessToken));
        _notificationService.Setup(s => s.SendAsync(
                _notificationEndpoint,
                NotificationToken,
                It.IsAny<IBackChannelNotificationRequest>(),
                BackchannelTokenDeliveryModes.Push))
            .ReturnsAsync(true);
        _storage.Setup(s => s.UpdateAsync(AuthReqId, request, _expiresIn)).Returns(Task.CompletedTask);
        _storage
            .Setup(s => s.TryRemoveAsync(AuthReqId))
            .ReturnsAsync(request);

        await CreatePushModeHandler().CompleteAuthenticationAsync(
            AuthReqId, request, PushClient(), _expiresIn);

        _storage.Verify(s => s.TryRemoveAsync(AuthReqId), Times.AtLeastOnce);
        _tokenRequestProcessor.Verify(p => p.ProcessAsync(It.IsAny<ValidTokenRequest>()), Times.Never);
        VerifyPushErrorSent(ErrorCodes.AccessDenied);
    }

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

    /// <summary>
    /// A push-mode request that cannot be delivered is removed, not left denied.
    /// </summary>
    /// <remarks>
    /// Reached when the notification endpoint or token is missing from the client's registration. It is the
    /// same situation as a refused subject - nothing can be delivered and the client cannot poll - so it
    /// leaves the same thing behind: nothing. Denying instead would strand a request its client can never
    /// read until the entry expired.
    /// </remarks>
    [Fact]
    public async Task CompleteAuthenticationAsync_PushMode_WhenNotConfiguredForDelivery_RemovesTheRequest()
    {
        var request = CreateRequest(UserId, requested: null);
        request.ClientNotificationToken = null;

        _storage
            .Setup(s => s.TryRemoveAsync(AuthReqId))
            .ReturnsAsync(request);

        await CreatePushModeHandler().CompleteAuthenticationAsync(
            AuthReqId, request, PushClient(), _expiresIn);

        _storage.Verify(s => s.TryRemoveAsync(AuthReqId), Times.AtLeastOnce);
        _storage.Verify(
            s => s.UpdateAsync(It.IsAny<string>(), It.IsAny<BackChannelAuthenticationRequest>(), It.IsAny<TimeSpan>()),
            Times.Never);
    }

    [Fact]
    public async Task CompleteAuthenticationAsync_PushMode_WhenNotConfiguredAndAlreadyTaken_Refuses()
    {
        var request = CreateRequest(UserId, requested: null);
        _storage.Setup(s => s.TryRemoveAsync(AuthReqId)).ReturnsAsync((BackChannelAuthenticationRequest?)null);

        await Assert.ThrowsAsync<InvalidOperationException>(
            () => CreatePushModeHandler().CompleteAuthenticationAsync(AuthReqId, request, PushClient(), _expiresIn));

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

    // The identifier a push delivery carries is sealed for the client held at completion, so the request is completed
    // only for a client holding the notification endpoint it was taken for
    [Theory]
    [InlineData("https://client.example.com/ciba/notify", true)]
    [InlineData("https://app.b.example/notify", false)]
    public async Task CompleteAuthenticationAsync_PushMode_ForAPairwiseClient_IssuesTokensOnlyWhileItHoldsTheEndpointTheRequestWasTakenFor(
        string clientEndpoint, bool issues)
    {
        var request = CreateRequest(UserId, requested: null);
        request.ClientNotificationEndpoint = _notificationEndpoint;
        var client = PushClient();
        client.BackChannelClientNotificationEndpoint = new Uri(clientEndpoint);
        client.SubjectType = SubjectTypes.Pairwise;
        client.SectorIdentifier = new Uri(clientEndpoint).Host;
        _tokenRequestProcessor
            .Setup(p => p.ProcessAsync(It.IsAny<ValidTokenRequest>()))
            .ReturnsAsync((Result<TokenIssued, OidcError>)new OidcError(ErrorCodes.InvalidRequest, "stop here"));
        _storage.Setup(s => s.TryRemoveAsync(AuthReqId)).ReturnsAsync(request);
        NotificationsAreAccepted();

        await CreatePushModeHandler().CompleteAuthenticationAsync(AuthReqId, request, client, _expiresIn);

        _tokenRequestProcessor.Verify(
            p => p.ProcessAsync(It.IsAny<ValidTokenRequest>()), issues ? Times.Once() : Times.Never());
        _storage.Verify(s => s.TryRemoveAsync(AuthReqId), issues ? Times.Once() : Times.AtLeastOnce());
        VerifyPushErrorSent(ErrorCodes.TransactionFailed);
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

    /// <summary>
    /// A request naming <paramref name="requested"/> and answered by <paramref name="authenticated"/>, stored
    /// as the pending record it answers: the SAME instance, which is what a host answering with a copy of the
    /// stored request amounts to for every field completion reads. What a host's copy that differs from the
    /// stored record does is driven by the tests building the two apart; a test needing another stored
    /// record arranges its own afterwards.
    /// </summary>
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

    /// <summary>
    /// A request whose client asked for <paramref name="requestedTypes"/> and whose host completed it with
    /// <paramref name="grantedTypes"/> on the grant, which is how a device interaction expresses what the
    /// end user actually approved. Stored as the pending record it answers, as <see cref="CreateRequest"/>
    /// is.
    /// </summary>
    private BackChannelAuthenticationRequest CreateRequestWithAuthorizationDetails(
        string[] requestedTypes,
        string[] grantedTypes,
        bool deliverable = false)
    {
        var request = new BackChannelAuthenticationRequest(
            new AuthorizedGrant(
                new AuthSession(UserId, "session_1", DateTimeOffset.UnixEpoch, "test"),
                new AuthorizationContext(ClientId, [Scopes.OpenId], null)
                {
                    AuthorizationDetails = Details(grantedTypes),
                }),
            StillPendingUntil)
        {
            ClientNotificationToken = NotificationToken,
            RequestedAuthorizationDetails = Details(requestedTypes),

            // Push delivery reads the endpoint off the REQUEST rather than off the client, so a fixture
            // without it refuses on the notification configuration before reaching anything else - which
            // makes every later assertion hold for a reason that is not the one under test.
            ClientNotificationEndpoint = deliverable
                ? new Uri("https://client.example.com/ciba/notify")
                : null,
        };

        StoredRecordIs(request);
        return request;
    }

    private static JsonArray Details(string[] types)
    {
        var details = new JsonArray();
        foreach (var type in types)
            details.Add(new JsonObject { ["type"] = type });

        return details;
    }

    [Fact]
    public async Task CompleteAuthenticationAsync_WhenTheGrantNarrowsTheRequest_Completes()
    {
        // The end user approved one of the two entries the client asked for. That is the whole point of the
        // seam, and RFC 9396 section 7 has the server return what was granted rather than what was asked for.
        var request = CreateRequestWithAuthorizationDetails(
            requestedTypes: ["payment_initiation", "account_information"],
            grantedTypes: ["account_information"]);

        _storage
            .Setup(s => s.UpdateAsync(AuthReqId, request, _expiresIn))
            .Returns(Task.CompletedTask);

        await CreatePollModeHandler().CompleteAuthenticationAsync(
            AuthReqId, request, PollClient(), _expiresIn);

        Assert.Equal(BackChannelAuthenticationStatus.Authenticated, request.Status);
    }

    [Fact]
    public async Task CompleteAuthenticationAsync_WhenTheGrantCarriesAnUnrequestedType_Denies()
    {
        // Narrowing is the host's to decide; widening is not. The comparison is against what the client
        // actually sent, which is why the request keeps its own copy: the grant's copy is the one the host
        // has just replaced.
        var request = CreateRequestWithAuthorizationDetails(
            requestedTypes: ["account_information"],
            grantedTypes: ["account_information", "payment_initiation"]);

        _storage
            .Setup(s => s.UpdateAsync(AuthReqId, request, _expiresIn))
            .Returns(Task.CompletedTask);

        await CreatePollModeHandler().CompleteAuthenticationAsync(
            AuthReqId, request, PollClient(), _expiresIn);

        Assert.Equal(BackChannelAuthenticationStatus.Denied, request.Status);
    }

    [Fact]
    public async Task CompleteAuthenticationAsync_WhenTheGrantSwapsATypeForAnother_Denies()
    {
        // Same number of entries on both sides, one of them a type nobody asked for. A comparison that
        // counted rather than compared would pass this, and counting is what every fixture with a
        // different number of entries silently allows.
        var request = CreateRequestWithAuthorizationDetails(
            requestedTypes: ["payment_initiation", "account_information"],
            grantedTypes: ["account_information", "medical_record"]);

        _storage
            .Setup(s => s.UpdateAsync(AuthReqId, request, _expiresIn))
            .Returns(Task.CompletedTask);

        await CreatePollModeHandler().CompleteAuthenticationAsync(
            AuthReqId, request, PollClient(), _expiresIn);

        Assert.Equal(BackChannelAuthenticationStatus.Denied, request.Status);
    }

    [Fact]
    public async Task CompleteAuthenticationAsync_WhenTheRequestPredatesTheRecordedBaseline_Completes()
    {
        // A request stored by a build that did not record what was asked for reads back with a null
        // baseline and its entries on the grant. Judging that against an empty baseline would refuse,
        // on the first completion after an upgrade, an authentication the end user has already approved.
        var request = CreateRequestWithAuthorizationDetails(
            requestedTypes: ["payment_initiation"],
            grantedTypes: ["payment_initiation"]);
        request.RequestedAuthorizationDetails = null;

        _storage
            .Setup(s => s.UpdateAsync(AuthReqId, request, _expiresIn))
            .Returns(Task.CompletedTask);

        await CreatePollModeHandler().CompleteAuthenticationAsync(
            AuthReqId, request, PollClient(), _expiresIn);

        Assert.Equal(BackChannelAuthenticationStatus.Authenticated, request.Status);
    }

    [Fact]
    public async Task CompleteAuthenticationAsync_WhenTheGrantCarriesDetailsAndTheRequestCarriedNone_Denies()
    {
        // Nothing was asked for, so nothing can have been granted: an entry appearing here came from the
        // host rather than from the client, and the client would receive authority it never requested.
        // An EMPTY baseline, which is how a request this build stored says the client asked for nothing.
        // Null would mean something else: a request written before the field existed.
        var request = CreateRequestWithAuthorizationDetails(
            requestedTypes: [],
            grantedTypes: ["payment_initiation"]);

        _storage
            .Setup(s => s.UpdateAsync(AuthReqId, request, _expiresIn))
            .Returns(Task.CompletedTask);

        await CreatePollModeHandler().CompleteAuthenticationAsync(
            AuthReqId, request, PollClient(), _expiresIn);

        Assert.Equal(BackChannelAuthenticationStatus.Denied, request.Status);
    }

    [Fact]
    public async Task CompleteAuthenticationAsync_PushMode_WhenTheValidatorAcceptsTheGrant_IssuesTheTokens()
    {
        var request = CreateRequestWithAuthorizationDetails(
            requestedTypes: ["payment_initiation"],
            grantedTypes: ["payment_initiation"],
            deliverable: true);

        _storage.Setup(s => s.TryRemoveAsync(AuthReqId)).ReturnsAsync(request);
        NotificationsAreAccepted();
        _tokenRequestProcessor
            .Setup(p => p.ProcessAsync(It.IsAny<ValidTokenRequest>()))
            .ReturnsAsync((Result<TokenIssued, OidcError>)new TokenIssued(
                new EncodedJsonWebToken(new Jwt.JsonWebToken(), EncodedAccessToken),
                TokenTypes.Bearer,
                TimeSpan.FromHours(1),
                TokenTypeIdentifiers.AccessToken));

        var policy = StubAuthorizationDetailsPolicy.Accepting;

        await CreatePushModeHandler(policy).CompleteAuthenticationAsync(
            AuthReqId, request, PushClient(), _expiresIn);

        Assert.Equal(1, policy.GrantedCalls);
        _tokenRequestProcessor.Verify(p => p.ProcessAsync(It.IsAny<ValidTokenRequest>()), Times.Once);
    }

    // Push mints at completion and never reaches the token endpoint, so a value raised inside an asked type
    // is caught only here.
    [Fact]
    public async Task CompleteAuthenticationAsync_PushMode_WhenTheValidatorRefusesTheGrant_SendsTheErrorAndNoTokens()
    {
        var request = CreateRequestWithAuthorizationDetails(
            requestedTypes: ["payment_initiation"],
            grantedTypes: ["payment_initiation"],
            deliverable: true);

        _storage.Setup(s => s.TryRemoveAsync(AuthReqId)).ReturnsAsync(request);
        NotificationsAreAccepted();

        var policy = StubAuthorizationDetailsPolicy.Refusing("instructedAmount exceeds the ceiling");

        await CreatePushModeHandler(policy).CompleteAuthenticationAsync(
            AuthReqId, request, PushClient(), _expiresIn);

        Assert.Equal(1, policy.GrantedCalls);
        Assert.NotNull(policy.LastRequested);
        Assert.Same(request.RequestedAuthorizationDetails, policy.LastRequested);
        _tokenRequestProcessor.VerifyNoOtherCalls();
        // The validator's own words are for the operator: the client is sent the fixed description, and
        // nothing of "instructedAmount exceeds the ceiling".
        VerifyPushErrorSent(ErrorCodes.AccessDenied);
        _notificationService.VerifyNoOtherCalls();
        _storage.Verify(s => s.TryRemoveAsync(AuthReqId), Times.AtLeastOnce);
    }

    [Fact]
    public async Task CompleteAuthenticationAsync_PushMode_WhenTheValidatorThrows_SendsTransactionFailedAndRethrows()
    {
        var request = CreateRequestWithAuthorizationDetails(
            requestedTypes: ["payment_initiation"],
            grantedTypes: ["payment_initiation"],
            deliverable: true);

        _storage.Setup(s => s.TryRemoveAsync(AuthReqId)).ReturnsAsync(request);
        NotificationsAreAccepted();

        var policy = StubAuthorizationDetailsPolicy.Throwing("the entry lost its amount");

        await Assert.ThrowsAsync<InvalidOperationException>(() => CreatePushModeHandler(policy)
            .CompleteAuthenticationAsync(AuthReqId, request, PushClient(), _expiresIn));

        _tokenRequestProcessor.VerifyNoOtherCalls();
        VerifyPushErrorSent(ErrorCodes.TransactionFailed);
        _notificationService.VerifyNoOtherCalls();
    }

    // The end user already approved this grant, so a normalising validator works on a copy and its edit refuses.
    [Fact]
    public async Task CompleteAuthenticationAsync_PushMode_WhenTheValidatorNormalises_RefusesAndLeavesTheGrant()
    {
        var request = CreateRequestWithAuthorizationDetails(
            requestedTypes: ["payment_initiation"],
            grantedTypes: ["payment_initiation"],
            deliverable: true);

        var granted = request.AuthorizedGrant.Context.AuthorizationDetails!;
        var before = granted.ToJsonString();

        _storage.Setup(s => s.TryRemoveAsync(AuthReqId)).ReturnsAsync(request);
        NotificationsAreAccepted();

        var policy = StubAuthorizationDetailsPolicy.Capping("instructedAmount", "100");

        await CreatePushModeHandler(policy).CompleteAuthenticationAsync(
            AuthReqId, request, PushClient(), _expiresIn);

        Assert.Equal(1, policy.GrantedCalls);
        _tokenRequestProcessor.VerifyNoOtherCalls();
        Assert.NotSame(granted, policy.LastSeen);
        Assert.Equal(before, granted.ToJsonString());
    }

    /// <summary>
    /// Only the push handler is wired to the per-type validators.
    /// </summary>
    /// <remarks>
    /// The decision this change rests on, asserted about the WIRING rather than about an outcome. Poll and
    /// ping meet the same question at the token endpoint when their client redeems, and asking it again at
    /// completion would pre-empt rather than add: a refusal at completion is a denial, and a denied CIBA
    /// request reaches its client as access_denied, where the redemption gate answers with the code
    /// RFC 9396 section 14.6 registers for this condition.
    ///
    /// A behavioural test cannot hold this. Driving a poll completion and asserting it succeeds passes
    /// identically whether the validators were never asked or were asked and accepted, so putting the gate
    /// back into the shared base - which is what a reader who finds this decision surprising would do -
    /// leaves such a test green. What separates the two states in THAT shape is whether the handler has a
    /// policy at all, which is what this asserts. A gate written somewhere other than a handler's
    /// constructor - in the router, say, which already resolves services - would pass this and is not what
    /// it guards against.
    ///
    /// Named types rather than a scan of the assembly, and the list is complete by construction rather
    /// than by luck: CIBA Core 1.0 defines exactly three delivery modes and this library ships a handler
    /// for each. A fourth would be a specification change, which is a moment somebody reads this anyway.
    /// </remarks>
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
    /// <summary>
    /// A completion refuses unless the store holds a PENDING record for the identifier, and touches
    /// neither storage nor delivery when it refuses.
    /// </summary>
    /// <remarks>
    /// One authentication, one completion. The end user answered once, so a second full token set is
    /// wrong whatever it contains - which is why this refuses rather than replaying the narrowed grant:
    /// replaying would make the second set correctly scoped and no less of a second set.
    /// <para>
    /// A null case, because a record that is GONE is not a lesser case of one that is spent and is not a
    /// value of the status enum at all: a poll can have redeemed and removed it, its lifetime can have
    /// run out, push's own refusal path removes it. Without this row a guard asking whether the status is
    /// something other than Pending passes every one of those straight through, mints, and writes the
    /// record back into existence - and the two shapes are indistinguishable over the enum alone.
    /// </para>
    /// <para>
    /// A row per mode, because the guard lives in the base and what must NOT run is each mode's own
    /// delivery. Loud rather than silent: nothing on this seam returns a value, so a host that was
    /// relying on the old behaviour learns about it from an exception rather than from a token set the
    /// end user refused.
    /// </para>
    /// </remarks>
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
            () => handler.CompleteAuthenticationAsync(AuthReqId, request, PollClient(), _expiresIn));

        // It read the stored record and did nothing else: the guard consults storage, and refusing
        // costs no write.
        _storage.Verify(s => s.TryGetAsync(AuthReqId), Times.Once);
        _storage.VerifyNoOtherCalls();
    }

    /// <summary>
    /// The decision comes from STORAGE, not from the caller's copy: a request handed in already marked
    /// Authenticated completes, because the stored record is the one that is pending.
    /// </summary>
    /// <remarks>
    /// This is the row that tells the guard's two possible shapes apart, and without it they are
    /// indistinguishable here: deleting the guard and pointing it at the caller's field turn exactly the
    /// same refusal rows red. And it is a shape hosts really take - the end-to-end fixture in this
    /// repository sets Status on its own copy before calling - so a guard reading that field refuses
    /// them on their FIRST completion, and is advisory besides, since whether it fires is up to the
    /// caller it exists to constrain.
    /// </remarks>
    [Fact]
    public async Task CompleteAuthenticationAsync_WhenTheCallerMarkedItsOwnCopy_TheStoredRecordDecides()
    {
        var request = CreateRequest(UserId, null);

        // What a host may do to its own copy before calling, and what must not decide anything.
        request.Status = BackChannelAuthenticationStatus.Authenticated;

        StoredRecordReads(BackChannelAuthenticationStatus.Pending);
        _storage.Setup(s => s.UpdateAsync(AuthReqId, request, _expiresIn)).Returns(Task.CompletedTask);

        var handler = CreatePollModeHandler();

        await handler.CompleteAuthenticationAsync(AuthReqId, request, PollClient(), _expiresIn);

        _storage.Verify(s => s.UpdateAsync(AuthReqId, request, _expiresIn), Times.Once);
    }

    /// <inheritdoc cref="CompleteAuthenticationAsync_PollMode_WhenTheStoreHasNoPendingRecord_Refuses"/>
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
            () => handler.CompleteAuthenticationAsync(AuthReqId, request, PingClient(), _expiresIn));

        // It read the stored record and did nothing else: the guard consults storage, and refusing
        // costs no write.
        _storage.Verify(s => s.TryGetAsync(AuthReqId), Times.Once);
        _storage.VerifyNoOtherCalls();
        _notificationService.VerifyNoOtherCalls();
    }

    /// <inheritdoc cref="CompleteAuthenticationAsync_PollMode_WhenTheStoreHasNoPendingRecord_Refuses"/>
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
            () => handler.CompleteAuthenticationAsync(AuthReqId, request, PushClient(), _expiresIn));

        // It read the stored record and did nothing else: the guard consults storage, and refusing
        // costs no write.
        _storage.Verify(s => s.TryGetAsync(AuthReqId), Times.Once);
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
            .Setup(s => s.TryRemoveAsync(AuthReqId))
            .Callback(() => order.Add("taken"))
            .ReturnsAsync(won ? request : null);

        _tokenRequestProcessor
            .Setup(p => p.ProcessAsync(It.IsAny<ValidTokenRequest>()))
            .Callback(() => order.Add("minted"))
            .ReturnsAsync((Result<TokenIssued, OidcError>)(
                new TokenIssued(
                    new EncodedJsonWebToken(new Jwt.JsonWebToken(), EncodedAccessToken),
                    TokenTypes.Bearer,
                    TimeSpan.FromHours(1),
                    TokenTypeIdentifiers.AccessToken)));

        _notificationService
            .Setup(s => s.SendAsync(
                _notificationEndpoint, NotificationToken, It.IsAny<IBackChannelNotificationRequest>(),
                BackchannelTokenDeliveryModes.Push))
            .Callback(() => order.Add("delivered"))
            .ReturnsAsync(true);

        var completion = CreatePushModeHandler().CompleteAuthenticationAsync(AuthReqId, request, PushClient(), _expiresIn);

        // The loser is refused rather than told it answered: its host must not believe tokens went out.
        if (won)
            await completion;
        else
            await Assert.ThrowsAsync<InvalidOperationException>(() => completion);

        Assert.Equal(won ? ["taken", "minted", "delivered"] : ["taken"], order);
    }
}
