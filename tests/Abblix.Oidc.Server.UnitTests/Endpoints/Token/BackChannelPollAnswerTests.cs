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
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Token.Grants;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.BackChannelAuthentication;
using Abblix.Oidc.Server.Features.BackChannelAuthentication.GrantProcessors;
using Abblix.Oidc.Server.Features.BackChannelAuthentication.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.PairwiseIdentifiers;
using Abblix.Oidc.Server.Features.Storages;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Abblix.Utils;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Moq;
using Xunit;
using StoredRequest = Abblix.Oidc.Server.Features.BackChannelAuthentication.BackChannelAuthenticationRequest;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Token;

/// <summary>
/// The end user's answer to a polled backchannel authentication request reaches the client whenever it lands.
/// </summary>
public class BackChannelPollAnswerTests
{
    private const string ClientId = "polling-client";
    private const string AuthReqId = "auth-req-id";

    private static readonly TimeSpan PollingInterval = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(5);

    private readonly FakeTimeProvider _clock = new(DateTimeOffset.UtcNow);

    private readonly LetsAnotherCallerIn _cache = new(
        new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions())),
        new EntityStorageKeyFactory().BackChannelAuthenticationRequestKey(AuthReqId));

    /// <summary>
    /// An answer landing while a poll is between its read and its reply is what that poll or the next one answers with.
    /// </summary>
    [Theory]
    [InlineData(BackChannelAuthenticationStatus.Authenticated, 1, 1)]
    [InlineData(BackChannelAuthenticationStatus.Denied, 1, 1)]
    [InlineData(BackChannelAuthenticationStatus.Authenticated, 2, 2)]
    [InlineData(BackChannelAuthenticationStatus.Denied, 2, 2)]
    public async Task AnAnswerLandingInsideAPoll_ReachesTheClient(
        BackChannelAuthenticationStatus answer, int landsInsideRead, int answeredByPoll)
    {
        await RequestAsync();
        _cache.OnRead(landsInsideRead, () => AnswerAsync(answer));

        var polls = 0;
        Result<AuthorizedGrant, OidcError> result;
        do
        {
            result = await PollAsync();
            _clock.Advance(PollingInterval);
        } while (++polls < 4 &&
                 result.TryGetFailure(out var pending) && pending.Error == ErrorCodes.AuthorizationPending);

        if (answer == BackChannelAuthenticationStatus.Authenticated)
        {
            Assert.True(result.TryGetSuccess(out var grant));
            Assert.Equal("end-user", grant.AuthSession.Subject);
        }
        else
        {
            Assert.True(result.TryGetFailure(out var error));
            Assert.Equal(ErrorCodes.AccessDenied, error.Error);
        }

        Assert.Equal(answeredByPoll, polls);
    }

    /// <summary>
    /// A poll sets the pace of the next one: before the interval is over the client is told to slow down.
    /// </summary>
    [Theory]
    [InlineData(4, ErrorCodes.SlowDown)]
    [InlineData(5, ErrorCodes.AuthorizationPending)]
    public async Task ASecondPoll_IsHeldToTheInterval(int secondsLater, string expected)
    {
        await RequestAsync();
        await PollAsync();
        _clock.Advance(TimeSpan.FromSeconds(secondsLater));

        Assert.True((await PollAsync()).TryGetFailure(out var error));
        Assert.Equal(expected, error.Error);
    }

    /// <summary>
    /// A poll sets the pace of the next one, and one that comes early moves the pace further out.
    /// </summary>
    [Fact]
    public async Task EachPoll_SetsThePaceOfTheNext()
    {
        await RequestAsync();

        Assert.Equal(ErrorCodes.AuthorizationPending, await PollErrorAsync());
        _clock.Advance(PollingInterval - TimeSpan.FromSeconds(1));
        Assert.Equal(ErrorCodes.SlowDown, await PollErrorAsync());
        _clock.Advance(PollingInterval);
        Assert.Equal(ErrorCodes.SlowDown, await PollErrorAsync());
        _clock.Advance(PollingInterval * 2);
        Assert.Equal(ErrorCodes.AuthorizationPending, await PollErrorAsync());
    }

    /// <summary>
    /// The instant a client is told to wait for never passes the expiry of its request.
    /// </summary>
    [Fact]
    public async Task ThePaceOfAnEarlyPoll_IsBoundedByTheRequestsExpiry()
    {
        await RequestAsync();
        var expiresAt = _clock.GetUtcNow() + Lifetime;
        _clock.Advance(Lifetime - PollingInterval);
        await PollAsync();

        Assert.Equal(ErrorCodes.SlowDown, await PollErrorAsync());

        Assert.Equal(expiresAt, await Schedule.TryGetNextPollAtAsync(
            ((IEntityStorageKeyFactory)new EntityStorageKeyFactory()).BackChannelAuthenticationNextPollKey(AuthReqId)));
    }

    /// <summary>
    /// An answer landing inside a poll that came early is what that poll answers with.
    /// </summary>
    [Fact]
    public async Task AnAnswerLandingInsideAnEarlyPoll_ReachesTheClient()
    {
        await RequestAsync();
        await PollAsync();
        _cache.OnRead(1, () => AnswerAsync(BackChannelAuthenticationStatus.Authenticated));

        Assert.True((await PollAsync()).TryGetSuccess(out var grant));
        Assert.Equal("end-user", grant.AuthSession.Subject);
    }

    private async Task<string> PollErrorAsync()
    {
        Assert.True((await PollAsync()).TryGetFailure(out var error));
        return error.Error;
    }

    private PollScheduleStore Schedule => new(new DistributedCacheStorage(_cache, new ProtobufSerializer()));

    private BackChannelRequestStorage Requests => new(
        new DistributedCacheStorage(_cache, new ProtobufSerializer()),
        Mock.Of<IAuthenticationRequestIdGenerator>(generator => generator.GenerateAuthenticationRequestId() == AuthReqId),
        new EntityStorageKeyFactory());

    private Task RequestAsync() => Requests.StoreAsync(
        new StoredRequest(
            new AuthorizedGrant(
                new AuthSession("end-user", "session", _clock.GetUtcNow(), "backchannel"),
                new AuthorizationContext(ClientId, [Scopes.OpenId], null)),
            _clock.GetUtcNow() + Lifetime)
        {
            Status = BackChannelAuthenticationStatus.Pending,
            NextPollAt = _clock.GetUtcNow(),
        },
        Lifetime);

    private async Task AnswerAsync(BackChannelAuthenticationStatus answer)
    {
        var request = await Requests.TryGetAsync(AuthReqId);
        Assert.NotNull(request);
        request.Status = answer;
        await Requests.UpdateAsync(AuthReqId, request, Lifetime);
    }

    private Task<Result<AuthorizedGrant, OidcError>> PollAsync()
    {
        var services = new ServiceCollection();
        services.AddKeyedSingleton<IBackChannelGrantProcessor>(
            BackchannelTokenDeliveryModes.Poll, new PollModeGrantProcessor(Requests));

        var subjects = new Mock<ISubjectTypeConverter>(MockBehavior.Strict);

        var handler = new BackChannelAuthenticationGrantHandler(
            NullLogger<BackChannelAuthenticationGrantHandler>.Instance,
            Requests,
            StubAuthorizationDetailsPolicy.Accepting,
            _clock,
            Options.Create(new OidcOptions
            {
                BackChannelAuthentication = new BackChannelAuthenticationOptions { PollingInterval = PollingInterval },
            }),
            services.BuildServiceProvider(),
            subjects.Object,
            pollSchedule: Schedule,
            keyFactory: new EntityStorageKeyFactory());

        return handler.AuthorizeAsync(
            new TokenRequest { AuthenticationRequestId = AuthReqId },
            new ClientInfo(ClientId) { BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Poll },
            TestContext.Current.CancellationToken);
    }
}
