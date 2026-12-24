// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.BackChannelAuthentication;
using Abblix.Oidc.Server.Features.BackChannelAuthentication.AuthenticationNotifiers;
using Abblix.Oidc.Server.Features.BackChannelAuthentication.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.PairwiseIdentifiers;
using Abblix.Oidc.Server.Features.Storages;
using Abblix.Oidc.Server.Features.Tokens;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Abblix.Utils;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Moq;
using Xunit;
using BackChannelAuthenticationRequest = Abblix.Oidc.Server.Features.BackChannelAuthentication.BackChannelAuthenticationRequest;

namespace Abblix.Oidc.Server.UnitTests.Features.BackChannelAuthentication;

/// <summary>
/// A push request answered by two callers at once is delivered by one of them.
/// </summary>
public class PushModeSimultaneousCompletionTests
{
    private const string ClientId = "push-client";
    private const string AuthReqId = "auth-req-id";

    private static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(5);

    private readonly LetsAnotherCallerIn _cache = new(
        new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions())),
        new EntityStorageKeyFactory().BackChannelAuthenticationRequestKey(AuthReqId));

    private readonly Mock<ITokenRequestProcessor> _tokens = new(MockBehavior.Strict);
    private readonly Mock<INotificationDeliveryService> _notifications = new(MockBehavior.Strict);

    /// <summary>
    /// The caller finding the request answered is refused as every answer to a request no longer pending is.
    /// </summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task TwoCompletionsAtOnce_IssueAndDeliverOnce(bool delivered)
    {
        await Requests.StoreAsync(NewRequest(), Lifetime);
        MintAndDeliver(delivered);

        _cache.OnRead(1, () => CompleteAsync());

        var refusal = await Record.ExceptionAsync(() => CompleteAsync());

        VerifyDeliveredOnce();
        Assert.IsType<InvalidOperationException>(refusal);
    }

    /// <summary>
    /// A refusal arriving while a completion is under way sends no error beside the tokens.
    /// </summary>
    [Fact]
    public async Task ARefusalMeetingACompletion_SendsNoErrorBesideTheTokens()
    {
        await Requests.StoreAsync(NewRequest(), Lifetime);
        MintAndDeliver(delivered: true);

        _cache.OnRead(1, () => CompleteAsync());

        var refusal = await Record.ExceptionAsync(() => CompleteAsync(grantedTo: "another-client"));

        VerifyDeliveredOnce();
        Assert.IsType<InvalidOperationException>(refusal);
    }

    /// <summary>
    /// A handler that puts a refused request away without looking whether it was still there sends no error either.
    /// </summary>
    [Fact]
    public async Task ARefusalMeetingACompletion_ThroughAHandlerRemovingTheRequestItself_SendsNoErrorBesideTheTokens()
    {
        await Requests.StoreAsync(NewRequest(), Lifetime);
        MintAndDeliver(delivered: true);

        _cache.OnRead(1, () => CompleteAsync());

        var refusal = await Record.ExceptionAsync(() => CompleteAsync(new RemovingHandler(this), "another-client"));

        VerifyDeliveredOnce();
        Assert.IsType<InvalidOperationException>(refusal);
    }

    private sealed class RemovingHandler(PushModeSimultaneousCompletionTests tests) : PushModeCompletionHandler(
        NullLogger<PushModeCompletionHandler>.Instance,
        tests.Requests,
        new Mock<ISubjectTypeConverter>(MockBehavior.Strict).Object,
        tests._notifications.Object,
        tests._tokens.Object,
        StubAuthorizationDetailsPolicy.Accepting)
    {
        protected override Task RefuseAsync(
            string authenticationRequestId, BackChannelAuthenticationRequest request, TimeSpan expiresIn)
            => TakeRequestAsync(authenticationRequestId);
    }

    private void MintAndDeliver(bool delivered)
    {
        _tokens
            .Setup(p => p.ProcessAsync(It.IsAny<ValidTokenRequest>()))
            .ReturnsAsync(Result<TokenIssued, OidcError>.Success(new TokenIssued(
                new EncodedJsonWebToken(new JsonWebToken(), "access-token"),
                TokenTypes.Bearer,
                TimeSpan.FromHours(1),
                new Uri("urn:ietf:params:oauth:token-type:access_token"))));
        _notifications
            .Setup(s => s.SendAsync(
                It.IsAny<Uri>(),
                It.IsAny<string>(),
                It.IsAny<IBackChannelNotificationRequest>(),
                BackchannelTokenDeliveryModes.Push))
            .ReturnsAsync(delivered);
    }

    private void VerifyDeliveredOnce()
    {
        _tokens.Verify(p => p.ProcessAsync(It.IsAny<ValidTokenRequest>()), Times.Once);
        _notifications.Verify(
            s => s.SendAsync(
                It.IsAny<Uri>(),
                It.IsAny<string>(),
                It.IsAny<BackChannelPushNotificationRequest>(),
                BackchannelTokenDeliveryModes.Push),
            Times.Once);
        _notifications.VerifyNoOtherCalls();
    }

    private BackChannelRequestStorage Requests => new(
        new DistributedCacheStorage(_cache, new ProtobufSerializer()),
        Mock.Of<IAuthenticationRequestIdGenerator>(generator => generator.GenerateAuthenticationRequestId() == AuthReqId),
        new EntityStorageKeyFactory());

    private static BackChannelAuthenticationRequest NewRequest(string grantedTo = ClientId) => new(
        new AuthorizedGrant(
            new AuthSession("end-user", "session", DateTimeOffset.UtcNow, "backchannel"),
            new AuthorizationContext(grantedTo, [Scopes.OpenId], null)),
        DateTimeOffset.UtcNow + Lifetime)
    {
        Status = BackChannelAuthenticationStatus.Pending,
        ClientNotificationEndpoint = new Uri("https://client.example.com/ciba/notify"),
        ClientNotificationToken = "notification-token",
    };

    private Task CompleteAsync(string grantedTo = ClientId)
        => CompleteAsync(
            new PushModeCompletionHandler(
                NullLogger<PushModeCompletionHandler>.Instance,
                Requests,
                new Mock<ISubjectTypeConverter>(MockBehavior.Strict).Object,
                _notifications.Object,
                _tokens.Object,
                StubAuthorizationDetailsPolicy.Accepting),
            grantedTo);

    private static Task CompleteAsync(PushModeCompletionHandler handler, string grantedTo)
        => handler.CompleteAuthenticationAsync(
            AuthReqId,
            NewRequest(grantedTo),
            new ClientInfo(ClientId) { BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Push },
            Lifetime);
}
