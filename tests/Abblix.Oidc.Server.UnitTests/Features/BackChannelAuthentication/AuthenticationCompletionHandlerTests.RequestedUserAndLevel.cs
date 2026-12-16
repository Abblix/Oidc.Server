// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using BackChannelPingNotificationRequest = Abblix.Oidc.Server.Model.BackChannelPingNotificationRequest;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.BackChannelAuthentication;
using Abblix.Oidc.Server.Features.BackChannelAuthentication.Interfaces;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.Tokens;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Utils;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.BackChannelAuthentication;

public partial class AuthenticationCompletionHandlerTests
{
    // Delivery would succeed, so only the refusal keeps the tokens back. Without an endpoint the delivery path
    // removes the request too, and the row would pass without the subject check.
    [Fact]
    public async Task CompleteAuthenticationAsync_PushMode_WhenAuthenticatedUserIsNotTheOneRequested_RemovesTheRequest()
    {
        var request = CreateRequest("somebody-else", requested: UserId);
        request.ClientNotificationEndpoint = _notificationEndpoint;

        _tokenRequestProcessor.Setup(p => p.ProcessAsync(TestTenant.Matched, It.IsAny<ValidTokenRequest>()))
            .ReturnsAsync((Result<TokenIssued, OidcError>)new TokenIssued(
                new EncodedJsonWebToken(new Jwt.JsonWebToken(), EncodedAccessToken),
                TokenTypes.Bearer,
                TimeSpan.FromHours(1),
                new Uri(TokenExchangeTokenTypes.AccessToken)));
        _notificationService
            .Setup(s => s.SendAsync(
                It.IsAny<Uri>(),
                It.IsAny<string>(),
                It.IsAny<IBackChannelNotificationRequest>(),
                It.IsAny<string>()))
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

    // A ping client may poll anyway, so the request is kept denied (access_denied, not expired_token) and pinged:
    // CIBA Core 1.0 section 10.2 sends the ping after a failed authentication too.
    [Fact]
    public async Task CompleteAuthenticationAsync_PingMode_WhenAuthenticatedUserIsNotTheOneRequested_Denies()
    {
        var request = CreateRequest("somebody-else", requested: UserId);
        request.ClientNotificationEndpoint = _notificationEndpoint;
        _notificationService
            .Setup(s => s.SendAsync(
                It.IsAny<Uri>(),
                It.IsAny<string>(),
                It.IsAny<IBackChannelNotificationRequest>(),
                It.IsAny<string>()))
            .ReturnsAsync(true);
        _storage
            .Setup(s => s.UpdateAsync(TestTenant.Matched, AuthReqId, request, _expiresIn))
            .Returns(Task.CompletedTask);

        await CreatePingModeHandler().CompleteAuthenticationAsync(
            SingleIssuer.Tenant,
            AuthReqId, request, PingClient(), _expiresIn);

        Assert.Equal(BackChannelAuthenticationStatus.Denied, request.Status);
        _storage.Verify(s => s.UpdateAsync(TestTenant.Matched, AuthReqId, request, _expiresIn), Times.Once);
        _storage.Verify(s => s.TryRemoveAsync(It.IsAny<TenantDefinition>(), It.IsAny<string>()), Times.Never);
        _notificationService.Verify(
            n => n.SendAsync(
                _notificationEndpoint,
                NotificationToken,
                It.Is<IBackChannelNotificationRequest>(
                    payload => payload is BackChannelPingNotificationRequest && payload.AuthenticationRequestId == AuthReqId),
                BackchannelTokenDeliveryModes.Ping),
            Times.Once);
    }

    // A request identifying the end user by login_hint alone leaves nothing to compare, so it must complete.
    [Fact]
    public async Task CompleteAuthenticationAsync_WhenTheRequestNamedNobody_Completes()
    {
        var request = CreateRequest("anybody", requested: null);
        _storage
            .Setup(s => s.UpdateAsync(TestTenant.Matched, AuthReqId, request, _expiresIn))
            .Returns(Task.CompletedTask);

        await CreatePollModeHandler().CompleteAuthenticationAsync(
            SingleIssuer.Tenant,
            AuthReqId, request, PollClient(), _expiresIn);

        Assert.Equal(BackChannelAuthenticationStatus.Authenticated, request.Status);
    }

    // OpenID Connect Core 1.0 section 5.5.1.1: an essential acr that cannot be met fails the authentication.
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
            .Setup(s => s.UpdateAsync(TestTenant.Matched, AuthReqId, request, _expiresIn))
            .Returns(Task.CompletedTask);

        await CreatePollModeHandler().CompleteAuthenticationAsync(
            SingleIssuer.Tenant,
            AuthReqId, request, PollClient(), _expiresIn);

        Assert.Equal(expected, request.Status);
    }

    // A context built afresh carries no claims, so the required level is read from the stored record.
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
            .Setup(s => s.UpdateAsync(TestTenant.Matched, AuthReqId, answered, _expiresIn))
            .Returns(Task.CompletedTask);

        await CreatePollModeHandler().CompleteAuthenticationAsync(
            SingleIssuer.Tenant,
            AuthReqId, answered, PollClient(), _expiresIn);

        Assert.Equal(BackChannelAuthenticationStatus.Denied, answered.Status);
    }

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
            .Setup(s => s.UpdateAsync(TestTenant.Matched, AuthReqId, request, _expiresIn))
            .Returns(Task.CompletedTask);

        await CreatePollModeHandler().CompleteAuthenticationAsync(
            SingleIssuer.Tenant,
            AuthReqId, request, PollClient(), _expiresIn);

        Assert.Equal(BackChannelAuthenticationStatus.Denied, request.Status);
    }

    // Written back without what the request recorded, the record the token endpoint reads would have nothing
    // to check against.
    [Fact]
    public async Task CompleteAuthenticationAsync_WritesBackWhatTheStoredRequestRecorded()
    {
        var stored = StoredRequestRecordingEverything();
        StoredRecordIs(stored);

        var answered = HostCopyCarryingNothing(stored, UserId, StrongLevel);
        BackChannelAuthenticationRequest? written = null;
        _storage
            .Setup(s => s.UpdateAsync(TestTenant.Matched, AuthReqId, It.IsAny<BackChannelAuthenticationRequest>(), _expiresIn))
            .Callback((TenantDefinition _, string _, BackChannelAuthenticationRequest record, TimeSpan _) => written = record)
            .Returns(Task.CompletedTask);

        await CreatePollModeHandler().CompleteAuthenticationAsync(
            SingleIssuer.Tenant,
            AuthReqId, answered, PollClient(), _expiresIn);

        Assert.NotNull(written);
        Assert.Equal(BackChannelAuthenticationStatus.Authenticated, written.Status);
        Assert.Equal(stored.RequestedSubjects, written.RequestedSubjects);
        Assert.Equal(stored.RequiredAuthContextClassRefs, written.RequiredAuthContextClassRefs);
        Assert.Equal(stored.RequestedAuthorizationDetails!.ToJsonString(), written.RequestedAuthorizationDetails!.ToJsonString());
    }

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
            .Setup(s => s.UpdateAsync(TestTenant.Matched, AuthReqId, answered, _expiresIn))
            .Returns(Task.CompletedTask);

        await CreatePollModeHandler().CompleteAuthenticationAsync(
            SingleIssuer.Tenant,
            AuthReqId, answered, PollClient(), _expiresIn);

        Assert.Equal(BackChannelAuthenticationStatus.Denied, answered.Status);
    }

    // A record stored without its levels takes them from its grant at completion, so the token endpoint
    // need not depend on the grant the host hands in.
    [Fact]
    public async Task CompleteAuthenticationAsync_RecordsTheLevelsOfARequestStoredWithoutThem()
    {
        var stored = CreateRequestRequiring(StrongLevel, null);
        StoredRecordIs(stored);

        var answered = HostCopyCarryingNothing(stored, UserId, StrongLevel);
        _storage
            .Setup(s => s.UpdateAsync(TestTenant.Matched, AuthReqId, answered, _expiresIn))
            .Returns(Task.CompletedTask);

        await CreatePollModeHandler().CompleteAuthenticationAsync(
            SingleIssuer.Tenant,
            AuthReqId, answered, PollClient(), _expiresIn);

        Assert.Equal(BackChannelAuthenticationStatus.Authenticated, answered.Status);
        Assert.Equal([StrongLevel], Assert.IsType<string[]>(answered.RequiredAuthContextClassRefs));
    }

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
            .Setup(s => s.UpdateAsync(TestTenant.Matched, AuthReqId, answered, _expiresIn))
            .Returns(Task.CompletedTask);
        _notificationService
            .Setup(s => s.SendAsync(
                It.IsAny<Uri>(),
                It.IsAny<string>(),
                It.IsAny<IBackChannelNotificationRequest>(),
                It.IsAny<string>()))
            .ReturnsAsync(true);

        await CreatePingModeHandler().CompleteAuthenticationAsync(
            SingleIssuer.Tenant,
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

    // Tokens are minted for the client named on the grant, so it must be the one that asked.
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
            .Setup(s => s.UpdateAsync(TestTenant.Matched, AuthReqId, It.IsAny<BackChannelAuthenticationRequest>(), _expiresIn))
            .Callback((TenantDefinition _, string _, BackChannelAuthenticationRequest record, TimeSpan _) => written = record)
            .Returns(Task.CompletedTask);

        await CreatePollModeHandler().CompleteAuthenticationAsync(
            SingleIssuer.Tenant,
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
}
