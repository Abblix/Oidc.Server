// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Microsoft.Extensions.Logging;
using Abblix.Oidc.Server.Features.Tokens.Formatters;
using Abblix.Oidc.Server.Common.Constants;
using Microsoft.Extensions.Logging.Abstractions;
using System;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.LogoutNotification;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.Tokens;
using Moq;
using Xunit;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;

namespace Abblix.Oidc.Server.UnitTests.Features.LogoutNotification;

public class BackChannelLogoutNotifierTests
{
    private readonly Mock<ILogoutTokenService> _logoutTokenService;
    private readonly Mock<ILogoutTokenSender> _logoutTokenSender;
    private readonly BackChannelLogoutNotifier _notifier;

    public BackChannelLogoutNotifierTests()
    {
        _logoutTokenService = new Mock<ILogoutTokenService>(MockBehavior.Strict);
        _logoutTokenSender = new Mock<ILogoutTokenSender>(MockBehavior.Strict);
        _notifier = new BackChannelLogoutNotifier(
            _logoutTokenService.Object, _logoutTokenSender.Object, NullLogger<BackChannelLogoutNotifier>.Instance);
    }

    // No usable key to encrypt to: the token is not sent in the clear, and the logout does not fail.
    [Fact]
    public async Task NotifyClientAsync_ALogoutTokenTheClientCannotBeSent_IsNotSent()
    {
        var clientInfo = CreateClientInfoWithBackChannelLogout();
        var logoutContext = CreateLogoutContext();
        _logoutTokenService
            .Setup(s => s.CreateLogoutTokenAsync(TestTenant.Matched, clientInfo, logoutContext))
            .ReturnsAsync(new Abblix.Oidc.Server.Common.OidcError(ErrorCodes.UnauthorizedClient, "no key to encrypt to"));

        await _notifier.NotifyClientAsync(SingleIssuer.Tenant, clientInfo, logoutContext);

        _logoutTokenSender.Verify(
            s => s.SendBackChannelLogoutAsync(It.IsAny<ClientInfo>(), It.IsAny<EncodedJsonWebToken>()), Times.Never);
    }

    // Information whatever the cause: the formatter that refused has already logged the cause at its own level.
    [Theory]
    [InlineData(ClientJwtRefusalCause.AlgorithmOutsideProfile, LogLevel.Information)]
    [InlineData(ClientJwtRefusalCause.NoTenantSigningKey, LogLevel.Information)]
    [InlineData(ClientJwtRefusalCause.NoClientEncryptionKey, LogLevel.Information)]
    [InlineData(null, LogLevel.Information)]
    public async Task NotifyClientAsync_ALogoutTokenNotIssued_IsRecordedAsInformation(
        ClientJwtRefusalCause? cause, LogLevel expected)
    {
        var clientInfo = CreateClientInfoWithBackChannelLogout();
        var logoutContext = CreateLogoutContext();
        var refusal = cause is { } named
            ? new ClientJwtRefusal(named, "cannot be signed")
            : new Abblix.Oidc.Server.Common.OidcError(ErrorCodes.UnauthorizedClient, "no key to encrypt to");
        _logoutTokenService
            .Setup(s => s.CreateLogoutTokenAsync(TestTenant.Matched, clientInfo, logoutContext))
            .ReturnsAsync(refusal);
        var loggers = new RecordingLoggerFactory();
        var notifier = new BackChannelLogoutNotifier(
            _logoutTokenService.Object, _logoutTokenSender.Object, loggers.CreateLogger<BackChannelLogoutNotifier>());

        await notifier.NotifyClientAsync(SingleIssuer.Tenant, clientInfo, logoutContext);

        var entry = Assert.Single(
            loggers.Entries,
            entry => entry.EventId.Id == LogEvents.LogoutNotification.BackChannelLogoutNotifier.LogoutTokenNotIssued);
        Assert.Equal(expected, entry.Level);
    }

    private static ClientInfo CreateClientInfo(BackChannelLogoutOptions? backChannelLogout)
    {
        var clientInfo = new ClientInfo(TestConstants.DefaultClientId)
        {
            BackChannelLogout = backChannelLogout
        };
        return clientInfo;
    }

    private static ClientInfo CreateClientInfoWithBackChannelLogout()
    {
        return CreateClientInfo(new BackChannelLogoutOptions(
            new Uri("https://client.example.com/backchannel_logout"),
            RequiresSessionId: true));
    }

    private static LogoutContext CreateLogoutContext(
        string? sessionId = null,
        string? subjectId = null,
        string? issuer = null)
    {
        return new LogoutContext(
            sessionId ?? "session_123",
            subjectId ?? "user_123",
            issuer ?? "https://server.example.com");
    }

    private static EncodedJsonWebToken CreateLogoutToken()
    {
        var token = new JsonWebToken
        {
            Header = new JsonWebTokenHeader(new System.Text.Json.Nodes.JsonObject()),
            Payload = new JsonWebTokenPayload(new System.Text.Json.Nodes.JsonObject())
        };
        return new EncodedJsonWebToken(token, "encoded.jwt.token");
    }

    [Fact]
    public void FrontChannelLogoutSupported_ShouldBeFalse()
    {
        Assert.False(_notifier.FrontChannelLogoutSupported);
    }

    [Fact]
    public void FrontChannelLogoutSessionSupported_ShouldBeFalse()
    {
        Assert.False(_notifier.FrontChannelLogoutSessionSupported);
    }

    [Fact]
    public void BackChannelLogoutSupported_ShouldBeTrue()
    {
        Assert.True(_notifier.BackChannelLogoutSupported);
    }

    [Fact]
    public void BackChannelLogoutSessionSupported_ShouldBeTrue()
    {
        Assert.True(_notifier.BackChannelLogoutSessionSupported);
    }

    [Fact]
    public async Task NotifyClientAsync_WithBackChannelLogout_ShouldCreateAndSendLogoutToken()
    {
        var clientInfo = CreateClientInfoWithBackChannelLogout();
        var logoutContext = CreateLogoutContext();
        var logoutToken = CreateLogoutToken();

        _logoutTokenService
            .Setup(s => s.CreateLogoutTokenAsync(TestTenant.Matched, clientInfo, logoutContext))
            .ReturnsAsync(logoutToken);

        _logoutTokenSender
            .Setup(s => s.SendBackChannelLogoutAsync(clientInfo, logoutToken))
            .Returns(Task.CompletedTask);

        await _notifier.NotifyClientAsync(SingleIssuer.Tenant, clientInfo, logoutContext);

        _logoutTokenService.Verify(
            s => s.CreateLogoutTokenAsync(TestTenant.Matched, clientInfo, logoutContext),
            Times.Once);
        _logoutTokenSender.Verify(
            s => s.SendBackChannelLogoutAsync(clientInfo, logoutToken),
            Times.Once);
    }

    [Fact]
    public async Task NotifyClientAsync_WithoutBackChannelLogout_ShouldReturnEarly()
    {
        var clientInfo = CreateClientInfo(backChannelLogout: null);
        var logoutContext = CreateLogoutContext();

        await _notifier.NotifyClientAsync(SingleIssuer.Tenant, clientInfo, logoutContext);

        _logoutTokenService.VerifyNoOtherCalls();
        _logoutTokenSender.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task NotifyClientAsync_ShouldPassCorrectClientInfoToTokenService()
    {
        var clientInfo = CreateClientInfoWithBackChannelLogout();
        var logoutContext = CreateLogoutContext();
        var logoutToken = CreateLogoutToken();

        ClientInfo? capturedClientInfo = null;

        _logoutTokenService
            .Setup(s => s.CreateLogoutTokenAsync(TestTenant.Matched, It.IsAny<ClientInfo>(), It.IsAny<LogoutContext>()))
            .Callback<TenantDefinition, ClientInfo, LogoutContext>((_, ci, _) => capturedClientInfo = ci)
            .ReturnsAsync(logoutToken);

        _logoutTokenSender
            .Setup(s => s.SendBackChannelLogoutAsync(It.IsAny<ClientInfo>(), It.IsAny<EncodedJsonWebToken>()))
            .Returns(Task.CompletedTask);

        await _notifier.NotifyClientAsync(SingleIssuer.Tenant, clientInfo, logoutContext);

        Assert.Same(clientInfo, capturedClientInfo);
    }

    [Fact]
    public async Task NotifyClientAsync_ShouldPassCorrectLogoutContextToTokenService()
    {
        var clientInfo = CreateClientInfoWithBackChannelLogout();
        var logoutContext = CreateLogoutContext();
        var logoutToken = CreateLogoutToken();

        LogoutContext? capturedContext = null;

        _logoutTokenService
            .Setup(s => s.CreateLogoutTokenAsync(TestTenant.Matched, It.IsAny<ClientInfo>(), It.IsAny<LogoutContext>()))
            .Callback<TenantDefinition, ClientInfo, LogoutContext>((_, _, lc) => capturedContext = lc)
            .ReturnsAsync(logoutToken);

        _logoutTokenSender
            .Setup(s => s.SendBackChannelLogoutAsync(It.IsAny<ClientInfo>(), It.IsAny<EncodedJsonWebToken>()))
            .Returns(Task.CompletedTask);

        await _notifier.NotifyClientAsync(SingleIssuer.Tenant, clientInfo, logoutContext);

        Assert.Same(logoutContext, capturedContext);
    }

    [Fact]
    public async Task NotifyClientAsync_ShouldCreateTokenBeforeSending()
    {
        var clientInfo = CreateClientInfoWithBackChannelLogout();
        var logoutContext = CreateLogoutContext();
        var logoutToken = CreateLogoutToken();
        var callOrder = new System.Collections.Generic.List<string>();

        _logoutTokenService
            .Setup(s => s.CreateLogoutTokenAsync(TestTenant.Matched, It.IsAny<ClientInfo>(), It.IsAny<LogoutContext>()))
            .Callback(() => callOrder.Add("create"))
            .ReturnsAsync(logoutToken);

        _logoutTokenSender
            .Setup(s => s.SendBackChannelLogoutAsync(It.IsAny<ClientInfo>(), It.IsAny<EncodedJsonWebToken>()))
            .Callback(() => callOrder.Add("send"))
            .Returns(Task.CompletedTask);

        await _notifier.NotifyClientAsync(SingleIssuer.Tenant, clientInfo, logoutContext);

        Assert.Equal(new[] { "create", "send" }, callOrder);
    }

    [Fact]
    public async Task NotifyClientAsync_ShouldPassCreatedTokenToSender()
    {
        var clientInfo = CreateClientInfoWithBackChannelLogout();
        var logoutContext = CreateLogoutContext();
        var logoutToken = CreateLogoutToken();

        EncodedJsonWebToken? capturedToken = null;

        _logoutTokenService
            .Setup(s => s.CreateLogoutTokenAsync(TestTenant.Matched, It.IsAny<ClientInfo>(), It.IsAny<LogoutContext>()))
            .ReturnsAsync(logoutToken);

        _logoutTokenSender
            .Setup(s => s.SendBackChannelLogoutAsync(It.IsAny<ClientInfo>(), It.IsAny<EncodedJsonWebToken>()))
            .Callback<ClientInfo, EncodedJsonWebToken>((_, t) => capturedToken = t)
            .Returns(Task.CompletedTask);

        await _notifier.NotifyClientAsync(SingleIssuer.Tenant, clientInfo, logoutContext);

        Assert.Same(logoutToken, capturedToken);
    }

    [Fact]
    public async Task NotifyClientAsync_WithDifferentSessionId_ShouldWork()
    {
        var clientInfo = CreateClientInfoWithBackChannelLogout();
        var logoutContext = CreateLogoutContext(sessionId: "different_session_456");
        var logoutToken = CreateLogoutToken();

        _logoutTokenService
            .Setup(s => s.CreateLogoutTokenAsync(TestTenant.Matched, clientInfo, logoutContext))
            .ReturnsAsync(logoutToken);

        _logoutTokenSender
            .Setup(s => s.SendBackChannelLogoutAsync(clientInfo, logoutToken))
            .Returns(Task.CompletedTask);

        await _notifier.NotifyClientAsync(SingleIssuer.Tenant, clientInfo, logoutContext);

        _logoutTokenService.Verify(
            s => s.CreateLogoutTokenAsync(
                TestTenant.Matched,
                It.Is<ClientInfo>(c => c == clientInfo),
                It.Is<LogoutContext>(lc => lc.SessionId == "different_session_456")),
            Times.Once);
    }

    [Fact]
    public async Task NotifyClientAsync_WithDifferentSubjectId_ShouldWork()
    {
        var clientInfo = CreateClientInfoWithBackChannelLogout();
        var logoutContext = CreateLogoutContext(subjectId: "different_user_789");
        var logoutToken = CreateLogoutToken();

        _logoutTokenService
            .Setup(s => s.CreateLogoutTokenAsync(TestTenant.Matched, clientInfo, logoutContext))
            .ReturnsAsync(logoutToken);

        _logoutTokenSender
            .Setup(s => s.SendBackChannelLogoutAsync(clientInfo, logoutToken))
            .Returns(Task.CompletedTask);

        await _notifier.NotifyClientAsync(SingleIssuer.Tenant, clientInfo, logoutContext);

        _logoutTokenService.Verify(
            s => s.CreateLogoutTokenAsync(
                TestTenant.Matched,
                It.Is<ClientInfo>(c => c == clientInfo),
                It.Is<LogoutContext>(lc => lc.SubjectId == "different_user_789")),
            Times.Once);
    }

    [Fact]
    public async Task NotifyClientAsync_WithDifferentIssuer_ShouldWork()
    {
        var clientInfo = CreateClientInfoWithBackChannelLogout();
        var logoutContext = CreateLogoutContext(issuer: "https://different.issuer.com");
        var logoutToken = CreateLogoutToken();

        _logoutTokenService
            .Setup(s => s.CreateLogoutTokenAsync(TestTenant.Matched, clientInfo, logoutContext))
            .ReturnsAsync(logoutToken);

        _logoutTokenSender
            .Setup(s => s.SendBackChannelLogoutAsync(clientInfo, logoutToken))
            .Returns(Task.CompletedTask);

        await _notifier.NotifyClientAsync(SingleIssuer.Tenant, clientInfo, logoutContext);

        _logoutTokenService.Verify(
            s => s.CreateLogoutTokenAsync(
                TestTenant.Matched,
                It.Is<ClientInfo>(c => c == clientInfo),
                It.Is<LogoutContext>(lc => lc.Issuer == "https://different.issuer.com")),
            Times.Once);
    }

    [Fact]
    public async Task NotifyClientAsync_WithDifferentLogoutUri_ShouldWork()
    {
        var logoutUri = new Uri("https://different.client.com/logout");
        var backChannelLogout = new BackChannelLogoutOptions(logoutUri, RequiresSessionId: true);
        var clientInfo = CreateClientInfo(backChannelLogout);
        var logoutContext = CreateLogoutContext();
        var logoutToken = CreateLogoutToken();

        _logoutTokenService
            .Setup(s => s.CreateLogoutTokenAsync(TestTenant.Matched, clientInfo, logoutContext))
            .ReturnsAsync(logoutToken);

        _logoutTokenSender
            .Setup(s => s.SendBackChannelLogoutAsync(clientInfo, logoutToken))
            .Returns(Task.CompletedTask);

        await _notifier.NotifyClientAsync(SingleIssuer.Tenant, clientInfo, logoutContext);

        Assert.Equal(logoutUri, clientInfo.BackChannelLogout!.Uri);
        _logoutTokenSender.Verify(
            s => s.SendBackChannelLogoutAsync(
                It.Is<ClientInfo>(c => c.BackChannelLogout!.Uri == logoutUri),
                It.IsAny<EncodedJsonWebToken>()),
            Times.Once);
    }

    [Fact]
    public async Task NotifyClientAsync_WithRequiresSessionIdFalse_ShouldWork()
    {
        var backChannelLogout = new BackChannelLogoutOptions(
            new Uri("https://client.example.com/backchannel_logout"),
            RequiresSessionId: false);
        var clientInfo = CreateClientInfo(backChannelLogout);
        var logoutContext = CreateLogoutContext();
        var logoutToken = CreateLogoutToken();

        _logoutTokenService
            .Setup(s => s.CreateLogoutTokenAsync(TestTenant.Matched, clientInfo, logoutContext))
            .ReturnsAsync(logoutToken);

        _logoutTokenSender
            .Setup(s => s.SendBackChannelLogoutAsync(clientInfo, logoutToken))
            .Returns(Task.CompletedTask);

        await _notifier.NotifyClientAsync(SingleIssuer.Tenant, clientInfo, logoutContext);

        Assert.False(clientInfo.BackChannelLogout!.RequiresSessionId);
        _logoutTokenService.Verify(
            s => s.CreateLogoutTokenAsync(TestTenant.Matched, It.IsAny<ClientInfo>(), It.IsAny<LogoutContext>()),
            Times.Once);
        _logoutTokenSender.Verify(
            s => s.SendBackChannelLogoutAsync(It.IsAny<ClientInfo>(), It.IsAny<EncodedJsonWebToken>()),
            Times.Once);
    }

    [Fact]
    public async Task NotifyClientAsync_WhenTokenServiceThrows_ShouldPropagateException()
    {
        var clientInfo = CreateClientInfoWithBackChannelLogout();
        var logoutContext = CreateLogoutContext();
        var exception = new InvalidOperationException("Token creation failed");

        _logoutTokenService
            .Setup(s => s.CreateLogoutTokenAsync(TestTenant.Matched, It.IsAny<ClientInfo>(), It.IsAny<LogoutContext>()))
            .ThrowsAsync(exception);

        var thrownException = await Assert.ThrowsAsync<InvalidOperationException>(
            () => _notifier.NotifyClientAsync(SingleIssuer.Tenant, clientInfo, logoutContext));

        Assert.Same(exception, thrownException);
        _logoutTokenSender.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task NotifyClientAsync_WhenTokenSenderThrows_ShouldPropagateException()
    {
        var clientInfo = CreateClientInfoWithBackChannelLogout();
        var logoutContext = CreateLogoutContext();
        var logoutToken = CreateLogoutToken();
        var exception = new InvalidOperationException("Token sending failed");

        _logoutTokenService
            .Setup(s => s.CreateLogoutTokenAsync(TestTenant.Matched, It.IsAny<ClientInfo>(), It.IsAny<LogoutContext>()))
            .ReturnsAsync(logoutToken);

        _logoutTokenSender
            .Setup(s => s.SendBackChannelLogoutAsync(It.IsAny<ClientInfo>(), It.IsAny<EncodedJsonWebToken>()))
            .ThrowsAsync(exception);

        var thrownException = await Assert.ThrowsAsync<InvalidOperationException>(
            () => _notifier.NotifyClientAsync(SingleIssuer.Tenant, clientInfo, logoutContext));

        Assert.Same(exception, thrownException);
        _logoutTokenService.Verify(
            s => s.CreateLogoutTokenAsync(TestTenant.Matched, It.IsAny<ClientInfo>(), It.IsAny<LogoutContext>()),
            Times.Once);
    }

    [Fact]
    public async Task NotifyClientAsync_WhenSenderThrowsHttpException_ShouldPropagateException()
    {
        var clientInfo = CreateClientInfoWithBackChannelLogout();
        var logoutContext = CreateLogoutContext();
        var logoutToken = CreateLogoutToken();
        var exception = new System.Net.Http.HttpRequestException("Network error");

        _logoutTokenService
            .Setup(s => s.CreateLogoutTokenAsync(TestTenant.Matched, It.IsAny<ClientInfo>(), It.IsAny<LogoutContext>()))
            .ReturnsAsync(logoutToken);

        _logoutTokenSender
            .Setup(s => s.SendBackChannelLogoutAsync(It.IsAny<ClientInfo>(), It.IsAny<EncodedJsonWebToken>()))
            .ThrowsAsync(exception);

        await Assert.ThrowsAsync<System.Net.Http.HttpRequestException>(
            () => _notifier.NotifyClientAsync(SingleIssuer.Tenant, clientInfo, logoutContext));
    }

    [Fact]
    public async Task NotifyClientAsync_WhenOperationCanceled_ShouldPropagateException()
    {
        var clientInfo = CreateClientInfoWithBackChannelLogout();
        var logoutContext = CreateLogoutContext();
        var exception = new TaskCanceledException("Operation canceled");

        _logoutTokenService
            .Setup(s => s.CreateLogoutTokenAsync(TestTenant.Matched, It.IsAny<ClientInfo>(), It.IsAny<LogoutContext>()))
            .ThrowsAsync(exception);

        await Assert.ThrowsAsync<TaskCanceledException>(
            () => _notifier.NotifyClientAsync(SingleIssuer.Tenant, clientInfo, logoutContext));
    }

    [Fact]
    public async Task NotifyClientAsync_MultipleSequentialCalls_ShouldWork()
    {
        var clientInfo = CreateClientInfoWithBackChannelLogout();
        var logoutContext1 = CreateLogoutContext(sessionId: "session_1", subjectId: "user_1");
        var logoutContext2 = CreateLogoutContext(sessionId: "session_2", subjectId: "user_2");
        var logoutToken1 = CreateLogoutToken();
        var logoutToken2 = CreateLogoutToken();

        _logoutTokenService
            .Setup(s => s.CreateLogoutTokenAsync(TestTenant.Matched, clientInfo, logoutContext1))
            .ReturnsAsync(logoutToken1);
        _logoutTokenService
            .Setup(s => s.CreateLogoutTokenAsync(TestTenant.Matched, clientInfo, logoutContext2))
            .ReturnsAsync(logoutToken2);

        _logoutTokenSender
            .Setup(s => s.SendBackChannelLogoutAsync(clientInfo, logoutToken1))
            .Returns(Task.CompletedTask);
        _logoutTokenSender
            .Setup(s => s.SendBackChannelLogoutAsync(clientInfo, logoutToken2))
            .Returns(Task.CompletedTask);

        await _notifier.NotifyClientAsync(SingleIssuer.Tenant, clientInfo, logoutContext1);
        await _notifier.NotifyClientAsync(SingleIssuer.Tenant, clientInfo, logoutContext2);

        _logoutTokenService.Verify(
            s => s.CreateLogoutTokenAsync(TestTenant.Matched, clientInfo, logoutContext1),
            Times.Once);
        _logoutTokenService.Verify(
            s => s.CreateLogoutTokenAsync(TestTenant.Matched, clientInfo, logoutContext2),
            Times.Once);
        _logoutTokenSender.Verify(
            s => s.SendBackChannelLogoutAsync(clientInfo, logoutToken1),
            Times.Once);
        _logoutTokenSender.Verify(
            s => s.SendBackChannelLogoutAsync(clientInfo, logoutToken2),
            Times.Once);
    }

    [Fact]
    public async Task NotifyClientAsync_ForDifferentClients_ShouldWork()
    {
        var clientInfo1 = new ClientInfo("client_1")
        {
            BackChannelLogout = new BackChannelLogoutOptions(
                new Uri("https://client1.example.com/logout"),
                RequiresSessionId: true)
        };
        var clientInfo2 = new ClientInfo("client_2")
        {
            BackChannelLogout = new BackChannelLogoutOptions(
                new Uri("https://client2.example.com/logout"),
                RequiresSessionId: false)
        };
        var logoutContext = CreateLogoutContext();
        var logoutToken1 = CreateLogoutToken();
        var logoutToken2 = CreateLogoutToken();

        _logoutTokenService
            .Setup(s => s.CreateLogoutTokenAsync(TestTenant.Matched, clientInfo1, logoutContext))
            .ReturnsAsync(logoutToken1);
        _logoutTokenService
            .Setup(s => s.CreateLogoutTokenAsync(TestTenant.Matched, clientInfo2, logoutContext))
            .ReturnsAsync(logoutToken2);

        _logoutTokenSender
            .Setup(s => s.SendBackChannelLogoutAsync(clientInfo1, logoutToken1))
            .Returns(Task.CompletedTask);
        _logoutTokenSender
            .Setup(s => s.SendBackChannelLogoutAsync(clientInfo2, logoutToken2))
            .Returns(Task.CompletedTask);

        await _notifier.NotifyClientAsync(SingleIssuer.Tenant, clientInfo1, logoutContext);
        await _notifier.NotifyClientAsync(SingleIssuer.Tenant, clientInfo2, logoutContext);

        _logoutTokenService.Verify(
            s => s.CreateLogoutTokenAsync(TestTenant.Matched, It.IsAny<ClientInfo>(), It.IsAny<LogoutContext>()),
            Times.Exactly(2));
        _logoutTokenSender.Verify(
            s => s.SendBackChannelLogoutAsync(It.IsAny<ClientInfo>(), It.IsAny<EncodedJsonWebToken>()),
            Times.Exactly(2));
    }

    [Fact]
    public async Task NotifyClientAsync_WithEmptySessionId_ShouldWork()
    {
        var clientInfo = CreateClientInfoWithBackChannelLogout();
        var logoutContext = CreateLogoutContext(sessionId: string.Empty);
        var logoutToken = CreateLogoutToken();

        _logoutTokenService
            .Setup(s => s.CreateLogoutTokenAsync(TestTenant.Matched, clientInfo, logoutContext))
            .ReturnsAsync(logoutToken);

        _logoutTokenSender
            .Setup(s => s.SendBackChannelLogoutAsync(clientInfo, logoutToken))
            .Returns(Task.CompletedTask);

        await _notifier.NotifyClientAsync(SingleIssuer.Tenant, clientInfo, logoutContext);

        _logoutTokenService.Verify(
            s => s.CreateLogoutTokenAsync(
                TestTenant.Matched,
                It.IsAny<ClientInfo>(),
                It.Is<LogoutContext>(lc => lc.SessionId == string.Empty)),
            Times.Once);
    }

    [Fact]
    public async Task NotifyClientAsync_WithEmptySubjectId_ShouldWork()
    {
        var clientInfo = CreateClientInfoWithBackChannelLogout();
        var logoutContext = CreateLogoutContext(subjectId: string.Empty);
        var logoutToken = CreateLogoutToken();

        _logoutTokenService
            .Setup(s => s.CreateLogoutTokenAsync(TestTenant.Matched, clientInfo, logoutContext))
            .ReturnsAsync(logoutToken);

        _logoutTokenSender
            .Setup(s => s.SendBackChannelLogoutAsync(clientInfo, logoutToken))
            .Returns(Task.CompletedTask);

        await _notifier.NotifyClientAsync(SingleIssuer.Tenant, clientInfo, logoutContext);

        _logoutTokenService.Verify(
            s => s.CreateLogoutTokenAsync(
                TestTenant.Matched,
                It.IsAny<ClientInfo>(),
                It.Is<LogoutContext>(lc => lc.SubjectId == string.Empty)),
            Times.Once);
    }

    [Fact]
    public async Task NotifyClientAsync_WithFrontChannelUris_ShouldIgnoreThem()
    {
        var clientInfo = CreateClientInfoWithBackChannelLogout();
        var logoutContext = CreateLogoutContext();
        logoutContext.FrontChannelLogoutRequestUris.Add(new Uri("https://front.example.com/logout"));
        var logoutToken = CreateLogoutToken();

        _logoutTokenService
            .Setup(s => s.CreateLogoutTokenAsync(TestTenant.Matched, clientInfo, logoutContext))
            .ReturnsAsync(logoutToken);

        _logoutTokenSender
            .Setup(s => s.SendBackChannelLogoutAsync(clientInfo, logoutToken))
            .Returns(Task.CompletedTask);

        await _notifier.NotifyClientAsync(SingleIssuer.Tenant, clientInfo, logoutContext);

        _logoutTokenService.Verify(
            s => s.CreateLogoutTokenAsync(TestTenant.Matched, It.IsAny<ClientInfo>(), It.IsAny<LogoutContext>()),
            Times.Once);
        _logoutTokenSender.Verify(
            s => s.SendBackChannelLogoutAsync(It.IsAny<ClientInfo>(), It.IsAny<EncodedJsonWebToken>()),
            Times.Once);
    }

    [Fact]
    public async Task NotifyClientAsync_ShouldCompleteAsynchronously()
    {
        var clientInfo = CreateClientInfoWithBackChannelLogout();
        var logoutContext = CreateLogoutContext();
        var logoutToken = CreateLogoutToken();
        var tcs = new TaskCompletionSource<Abblix.Utils.Result<EncodedJsonWebToken, Abblix.Oidc.Server.Common.OidcError>>();

        _logoutTokenService
            .Setup(s => s.CreateLogoutTokenAsync(TestTenant.Matched, It.IsAny<ClientInfo>(), It.IsAny<LogoutContext>()))
            .Returns(tcs.Task);

        _logoutTokenSender
            .Setup(s => s.SendBackChannelLogoutAsync(It.IsAny<ClientInfo>(), It.IsAny<EncodedJsonWebToken>()))
            .Returns(Task.CompletedTask);

        var notifyTask = _notifier.NotifyClientAsync(SingleIssuer.Tenant, clientInfo, logoutContext);
        Assert.False(notifyTask.IsCompleted);

        tcs.SetResult(logoutToken);
        await notifyTask;

        Assert.True(notifyTask.IsCompleted);
    }

    [Fact]
    public async Task NotifyClientAsync_WithVeryLongSessionId_ShouldWork()
    {
        var clientInfo = CreateClientInfoWithBackChannelLogout();
        var longSessionId = new string('a', 1000);
        var logoutContext = CreateLogoutContext(sessionId: longSessionId);
        var logoutToken = CreateLogoutToken();

        _logoutTokenService
            .Setup(s => s.CreateLogoutTokenAsync(TestTenant.Matched, clientInfo, logoutContext))
            .ReturnsAsync(logoutToken);

        _logoutTokenSender
            .Setup(s => s.SendBackChannelLogoutAsync(clientInfo, logoutToken))
            .Returns(Task.CompletedTask);

        await _notifier.NotifyClientAsync(SingleIssuer.Tenant, clientInfo, logoutContext);

        _logoutTokenService.Verify(
            s => s.CreateLogoutTokenAsync(
                TestTenant.Matched,
                It.IsAny<ClientInfo>(),
                It.Is<LogoutContext>(lc => lc.SessionId.Length == 1000)),
            Times.Once);
    }

    [Fact]
    public async Task NotifyClientAsync_WithSpecialCharactersInSessionId_ShouldWork()
    {
        var clientInfo = CreateClientInfoWithBackChannelLogout();
        var sessionId = "session-123_456.789~abc";
        var logoutContext = CreateLogoutContext(sessionId: sessionId);
        var logoutToken = CreateLogoutToken();

        _logoutTokenService
            .Setup(s => s.CreateLogoutTokenAsync(TestTenant.Matched, clientInfo, logoutContext))
            .ReturnsAsync(logoutToken);

        _logoutTokenSender
            .Setup(s => s.SendBackChannelLogoutAsync(clientInfo, logoutToken))
            .Returns(Task.CompletedTask);

        await _notifier.NotifyClientAsync(SingleIssuer.Tenant, clientInfo, logoutContext);

        _logoutTokenService.Verify(
            s => s.CreateLogoutTokenAsync(
                TestTenant.Matched,
                It.IsAny<ClientInfo>(),
                It.Is<LogoutContext>(lc => lc.SessionId == sessionId)),
            Times.Once);
    }

    [Fact]
    public async Task NotifyClientAsync_WithHttpsUri_ShouldWork()
    {
        var httpsUri = new Uri("https://secure.client.com/logout");
        var backChannelLogout = new BackChannelLogoutOptions(httpsUri, RequiresSessionId: true);
        var clientInfo = CreateClientInfo(backChannelLogout);
        var logoutContext = CreateLogoutContext();
        var logoutToken = CreateLogoutToken();

        _logoutTokenService
            .Setup(s => s.CreateLogoutTokenAsync(TestTenant.Matched, clientInfo, logoutContext))
            .ReturnsAsync(logoutToken);

        _logoutTokenSender
            .Setup(s => s.SendBackChannelLogoutAsync(clientInfo, logoutToken))
            .Returns(Task.CompletedTask);

        await _notifier.NotifyClientAsync(SingleIssuer.Tenant, clientInfo, logoutContext);

        Assert.Equal("https", clientInfo.BackChannelLogout!.Uri.Scheme);
        _logoutTokenSender.Verify(
            s => s.SendBackChannelLogoutAsync(It.IsAny<ClientInfo>(), It.IsAny<EncodedJsonWebToken>()),
            Times.Once);
    }

    [Fact]
    public async Task NotifyClientAsync_WithQueryParametersInUri_ShouldWork()
    {
        var uriWithQuery = new Uri("https://client.example.com/logout?param=value");
        var backChannelLogout = new BackChannelLogoutOptions(uriWithQuery, RequiresSessionId: true);
        var clientInfo = CreateClientInfo(backChannelLogout);
        var logoutContext = CreateLogoutContext();
        var logoutToken = CreateLogoutToken();

        _logoutTokenService
            .Setup(s => s.CreateLogoutTokenAsync(TestTenant.Matched, clientInfo, logoutContext))
            .ReturnsAsync(logoutToken);

        _logoutTokenSender
            .Setup(s => s.SendBackChannelLogoutAsync(clientInfo, logoutToken))
            .Returns(Task.CompletedTask);

        await _notifier.NotifyClientAsync(SingleIssuer.Tenant, clientInfo, logoutContext);

        Assert.Contains("param=value", clientInfo.BackChannelLogout!.Uri.Query);
        _logoutTokenSender.Verify(
            s => s.SendBackChannelLogoutAsync(It.IsAny<ClientInfo>(), It.IsAny<EncodedJsonWebToken>()),
            Times.Once);
    }

    [Fact]
    public async Task NotifyClientAsync_WithFragmentInUri_ShouldWork()
    {
        var uriWithFragment = new Uri("https://client.example.com/logout#section");
        var backChannelLogout = new BackChannelLogoutOptions(uriWithFragment, RequiresSessionId: true);
        var clientInfo = CreateClientInfo(backChannelLogout);
        var logoutContext = CreateLogoutContext();
        var logoutToken = CreateLogoutToken();

        _logoutTokenService
            .Setup(s => s.CreateLogoutTokenAsync(TestTenant.Matched, clientInfo, logoutContext))
            .ReturnsAsync(logoutToken);

        _logoutTokenSender
            .Setup(s => s.SendBackChannelLogoutAsync(clientInfo, logoutToken))
            .Returns(Task.CompletedTask);

        await _notifier.NotifyClientAsync(SingleIssuer.Tenant, clientInfo, logoutContext);

        Assert.Equal("#section", clientInfo.BackChannelLogout!.Uri.Fragment);
        _logoutTokenSender.Verify(
            s => s.SendBackChannelLogoutAsync(It.IsAny<ClientInfo>(), It.IsAny<EncodedJsonWebToken>()),
            Times.Once);
    }

    [Fact]
    public async Task NotifyClientAsync_WithDifferentClientIds_ShouldWork()
    {
        var clientInfo1 = new ClientInfo("client_abc_123")
        {
            BackChannelLogout = new BackChannelLogoutOptions(
                new Uri("https://client.example.com/logout"),
                RequiresSessionId: true)
        };
        var clientInfo2 = new ClientInfo("client_xyz_789")
        {
            BackChannelLogout = new BackChannelLogoutOptions(
                new Uri("https://client.example.com/logout"),
                RequiresSessionId: true)
        };
        var logoutContext = CreateLogoutContext();
        var logoutToken1 = CreateLogoutToken();
        var logoutToken2 = CreateLogoutToken();

        _logoutTokenService
            .Setup(s => s.CreateLogoutTokenAsync(TestTenant.Matched, clientInfo1, logoutContext))
            .ReturnsAsync(logoutToken1);
        _logoutTokenService
            .Setup(s => s.CreateLogoutTokenAsync(TestTenant.Matched, clientInfo2, logoutContext))
            .ReturnsAsync(logoutToken2);

        _logoutTokenSender
            .Setup(s => s.SendBackChannelLogoutAsync(clientInfo1, logoutToken1))
            .Returns(Task.CompletedTask);
        _logoutTokenSender
            .Setup(s => s.SendBackChannelLogoutAsync(clientInfo2, logoutToken2))
            .Returns(Task.CompletedTask);

        await _notifier.NotifyClientAsync(SingleIssuer.Tenant, clientInfo1, logoutContext);
        await _notifier.NotifyClientAsync(SingleIssuer.Tenant, clientInfo2, logoutContext);

        Assert.NotEqual(clientInfo1.ClientId, clientInfo2.ClientId);
        _logoutTokenService.Verify(
            s => s.CreateLogoutTokenAsync(TestTenant.Matched, It.IsAny<ClientInfo>(), It.IsAny<LogoutContext>()),
            Times.Exactly(2));
        _logoutTokenSender.Verify(
            s => s.SendBackChannelLogoutAsync(It.IsAny<ClientInfo>(), It.IsAny<EncodedJsonWebToken>()),
            Times.Exactly(2));
    }
}
