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
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.DeviceAuthorization;
using Abblix.Oidc.Server.Features.Storages;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Abblix.Utils;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Xunit;
using StoredRequest = Abblix.Oidc.Server.Features.DeviceAuthorization.DeviceAuthorizationRequest;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Token;

/// <summary>
/// The end user's answer to a polled device authorization request reaches the device whenever it lands.
/// </summary>
public class DevicePollAnswerTests
{
    private const string ClientId = "polling-device";
    private const string DeviceCode = "device-code";

    private static readonly TimeSpan PollingInterval = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(5);

    private readonly FakeTimeProvider _clock = new(DateTimeOffset.UtcNow);

    private readonly LetsAnotherCallerIn _cache = new(
        new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions())),
        new EntityStorageKeyFactory().DeviceAuthorizationRequestKey(DeviceCode));

    /// <summary>
    /// An answer landing while a poll is between a read and its reply is what that poll or the next one answers with.
    /// </summary>
    [Theory]
    [InlineData(DeviceAuthorizationStatus.Authorized, 1, 1)]
    [InlineData(DeviceAuthorizationStatus.Denied, 1, 1)]
    [InlineData(DeviceAuthorizationStatus.Authorized, 2, 2)]
    [InlineData(DeviceAuthorizationStatus.Denied, 2, 2)]
    public async Task AnAnswerLandingInsideAPoll_ReachesTheDevice(
        DeviceAuthorizationStatus answer, int landsInsideRead, int answeredByPoll)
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

        if (answer == DeviceAuthorizationStatus.Authorized)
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

    private async Task<string> PollErrorAsync()
    {
        Assert.True((await PollAsync()).TryGetFailure(out var error));
        return error.Error;
    }

    private DeviceAuthorizationStorage Requests => new(
        NullLogger<DeviceAuthorizationStorage>.Instance,
        _cache,
        new ProtobufSerializer(),
        new EntityStorageKeyFactory(),
        _clock);

    private Task RequestAsync() => Requests.StoreAsync(
        DeviceCode,
        new StoredRequest(ClientId, [Scopes.OpenId], null, "USER-CODE")
        {
            Status = DeviceAuthorizationStatus.Pending,
            NextPollAt = _clock.GetUtcNow(),
        },
        Lifetime);

    private async Task AnswerAsync(DeviceAuthorizationStatus answer)
    {
        var request = await Requests.TryGetByDeviceCodeAsync(DeviceCode);
        Assert.NotNull(request);
        request.Status = answer;
        if (answer == DeviceAuthorizationStatus.Authorized)
        {
            request.AuthorizedGrant = new AuthorizedGrant(
                new AuthSession("end-user", "session", _clock.GetUtcNow(), "device"),
                new AuthorizationContext(ClientId, [Scopes.OpenId], null));
        }

        await Requests.UpdateAsync(DeviceCode, request, Lifetime);
    }

    private Task<Result<AuthorizedGrant, OidcError>> PollAsync()
        => new DeviceCodeGrantHandler(
            NullLogger<DeviceCodeGrantHandler>.Instance,
            Requests,
            StubAuthorizationDetailsPolicy.Accepting,
            _clock,
            Options.Create(new OidcOptions
            {
                DeviceAuthorization = new DeviceAuthorizationOptions
                {
                    CodeLifetime = Lifetime,
                    PollingInterval = PollingInterval,
                    DeviceCodeLength = 32,
                    UserCodeLength = 8,
                    VerificationUri = new Uri("https://auth.example.com/device"),
                },
            }),
            new PollScheduleStore(new DistributedCacheStorage(_cache, new ProtobufSerializer())),
            new EntityStorageKeyFactory()).AuthorizeAsync(
            new TokenRequest { DeviceCode = DeviceCode },
            new ClientInfo(ClientId),
            TestContext.Current.CancellationToken);
}
