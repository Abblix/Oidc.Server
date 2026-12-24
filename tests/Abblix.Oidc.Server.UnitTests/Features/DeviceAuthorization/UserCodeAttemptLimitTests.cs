// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Threading;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.DeviceAuthorization;
using Abblix.Oidc.Server.Features.DeviceAuthorization.Interfaces;
using Abblix.Oidc.Server.Features.Storages;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Abblix.Utils;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Moq;
using Xunit;
using RateLimitState = Abblix.Oidc.Server.Features.Storages.Proto.RateLimitState;

namespace Abblix.Oidc.Server.UnitTests.Features.DeviceAuthorization;

/// <summary>
/// Every operation that takes a user code is limited and counted alike, over the limiter the library supplies.
/// </summary>
public class UserCodeAttemptLimitTests
{
    private const string UserCode = "12345678";
    private const string DeviceCode = "device-code";
    private const string ClientId = "client";
    private const string Address = "203.0.113.7";
    private const string MappedAddress = "::ffff:203.0.113.7";
    private const string OtherAddress = "203.0.113.8";

    private static readonly DateTimeOffset Now = new(2026, 10, 21, 9, 0, 0, TimeSpan.Zero);

    private static readonly OidcOptions Options = new()
    {
        DeviceAuthorization = new DeviceAuthorizationOptions
        {
            CodeLifetime = TimeSpan.FromMinutes(5),
            PollingInterval = TimeSpan.FromSeconds(5),
            DeviceCodeLength = 32,
            UserCodeLength = 8,
            VerificationUri = new Uri("https://auth.example.com/device"),
        },
    };

    private static readonly AuthorizedGrant Grant = new(
        new AuthSession("subject", "session", Now, "pwd"),
        new AuthorizationContext(ClientId, [Scopes.OpenId], null));

    public enum Operation { Verify, Approve, Deny }

    private readonly FakeTimeProvider _time = new(Now);
    private readonly IEntityStorageKeyFactory _keys = new EntityStorageKeyFactory();
    private readonly IEntityStorage _storage;
    private readonly DeviceAuthorizationRequest _request =
        new(ClientId, [Scopes.OpenId], null, UserCode) { ExpiresAt = Now.AddMinutes(5) };

    private IPAddress? _address = IPAddress.Parse(Address);

    public UserCodeAttemptLimitTests()
    {
        _storage = new DistributedCacheStorage(
            new MemoryDistributedCache(Microsoft.Extensions.Options.Options.Create(
                new MemoryDistributedCacheOptions { Clock = new StoreClock(_time) })),
            new ProtobufSerializer());
    }

    /// <summary>
    /// Failed decisions spend the budget of the address they come from, and once it is spent a decision on a
    /// pending code is refused until the window is over.
    /// </summary>
    [Theory]
    [InlineData(Operation.Approve, Operation.Approve)]
    [InlineData(Operation.Approve, Operation.Verify)]
    [InlineData(Operation.Deny, Operation.Deny)]
    [InlineData(Operation.Deny, Operation.Verify)]
    [InlineData(Operation.Verify, Operation.Approve)]
    [InlineData(Operation.Verify, Operation.Deny)]
    public async Task FailedAttempts_SpendTheBudgetOfTheirAddress(Operation failing, Operation next)
    {
        await SpendTheBudgetAsync(failing);

        Assert.False(await TryAsync(next, UserCode));
        Assert.Equal(DeviceAuthorizationStatus.Pending, _request.Status);

        _time.Advance(Options.DeviceAuthorization!.RateLimitSlidingWindow + TimeSpan.FromSeconds(1));

        Assert.True(await TryAsync(next, UserCode));
    }

    /// <summary>
    /// An IPv4 address and the same address mapped to IPv6 share one budget.
    /// </summary>
    [Theory]
    [InlineData(MappedAddress, Address, Operation.Verify)]
    [InlineData(MappedAddress, Address, Operation.Approve)]
    [InlineData(Address, MappedAddress, Operation.Verify)]
    [InlineData(Address, MappedAddress, Operation.Deny)]
    public async Task OneAddress_HasOneBudgetInEitherSpelling(string failing, string next, Operation operation)
    {
        _address = IPAddress.Parse(failing);
        await SpendTheBudgetAsync(operation);

        _address = IPAddress.Parse(next);
        Assert.False(await TryAsync(operation, UserCode));

        _address = IPAddress.Parse(OtherAddress);
        Assert.True(await TryAsync(operation, UserCode));
    }

    /// <summary>
    /// Requests without an address share one budget.
    /// </summary>
    [Fact]
    public async Task RequestsWithoutAnAddress_ShareOneBudget()
    {
        _address = null;
        await SpendTheBudgetAsync(Operation.Approve);

        Assert.False(await TryAsync(Operation.Approve, UserCode));
    }

    /// <summary>
    /// A decision on a code that can no longer be decided counts as a failure against that code, however it was typed.
    /// </summary>
    [Theory]
    [InlineData(Operation.Approve, true)]
    [InlineData(Operation.Approve, false)]
    [InlineData(Operation.Deny, true)]
    [InlineData(Operation.Deny, false)]
    public async Task ADecisionOnADeadCode_CountsAsAFailure(Operation operation, bool expired)
    {
        if (expired)
            _request.ExpiresAt = Now;
        else
            _request.Status = DeviceAuthorizationStatus.Denied;

        Assert.False(await TryAsync(operation, UserCode.Insert(4, "-")));

        var state = await _storage.GetAsync<RateLimitState>(_keys.UserCodeRateLimitKey(UserCode), false);
        Assert.Equal(1, state?.FailureCount);
    }

    /// <summary>
    /// An attempt at a value no authorization carries counts against its address alone, so the value stays usable
    /// for a code issued later.
    /// </summary>
    [Theory]
    [InlineData(Operation.Verify)]
    [InlineData(Operation.Approve)]
    [InlineData(Operation.Deny)]
    public async Task AnAttemptAtAValueNeverIssued_CountsAgainstItsAddressAlone(Operation operation)
    {
        const string neverIssued = "00000000";

        Assert.False(await TryAsync(operation, neverIssued));

        Assert.Null(await _storage.GetAsync<RateLimitState>(_keys.UserCodeRateLimitKey(neverIssued), false));
        var state = await _storage.GetAsync<RateLimitState>(_keys.IpRateLimitKey(Address), false);
        Assert.Equal(1, state?.FailureCount);
    }

    /// <summary>
    /// A limiter of the host's own that has no count for values never issued is told of the attempt by its address,
    /// under one name for them all.
    /// </summary>
    [Fact]
    public async Task ALimiterWithoutACountForUnknownCodes_CountsThemUnderOneName()
    {
        var limiter = new HostLimiter();

        await ((IUserCodeRateLimiter)limiter).RecordUnknownCodeAsync(Address);
        await ((IUserCodeRateLimiter)limiter).RecordUnknownCodeAsync(OtherAddress);

        Assert.Equal([Address, OtherAddress], limiter.Failures.Select(failure => failure.Address));
        Assert.Single(limiter.Failures.Select(failure => failure.UserCode).Distinct());
    }

    private sealed class HostLimiter : IUserCodeRateLimiter
    {
        public List<(string UserCode, string Address)> Failures { get; } = [];

        public Task<Result<bool, TimeSpan>> CheckAsync(string userCode, string clientIdentifier)
            => throw new NotSupportedException();

        public Task RecordFailureAsync(string userCode, string clientIdentifier)
        {
            Failures.Add((userCode, clientIdentifier));
            return Task.CompletedTask;
        }

        public Task RecordSuccessAsync(string userCode, string clientIdentifier) => throw new NotSupportedException();
    }

    /// <summary>
    /// Of two failures recorded together both are counted, against the code and against the address.
    /// </summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task FailuresRecordedTogether_AreAllCounted(bool againstTheAddress)
    {
        var key = againstTheAddress ? _keys.IpRateLimitKey(Address) : _keys.UserCodeRateLimitKey(UserCode);
        var storage = new HeldReadStorage(_storage, key);

        var first = Limiter(storage).RecordFailureAsync(UserCode, Address);
        var second = Limiter(storage).RecordFailureAsync(UserCode, Address);

        storage.Release();
        await Task.WhenAll(first, second)
            .WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);

        var state = await _storage.GetAsync<RateLimitState>(key, false);
        Assert.Equal(2, state?.FailureCount);
    }

    /// <summary>
    /// A failure after the window is over starts the count of its address again.
    /// </summary>
    [Fact]
    public async Task AFailureInANewWindow_StartsTheCountOfItsAddressAgain()
    {
        await Limiter(_storage).RecordFailureAsync(UserCode, Address);
        await Limiter(_storage).RecordFailureAsync(UserCode, Address);
        _time.Advance(Options.DeviceAuthorization!.RateLimitSlidingWindow + TimeSpan.FromSeconds(1));
        await Limiter(_storage).RecordFailureAsync(UserCode, Address);

        var state = await _storage.GetAsync<RateLimitState>(_keys.IpRateLimitKey(Address), false);
        Assert.Equal(1, state?.FailureCount);
        Assert.Equal(_time.GetUtcNow(), state?.FirstFailureAt.ToDateTimeOffset());
    }

    private async Task SpendTheBudgetAsync(Operation operation)
    {
        for (var i = 0; i < Options.DeviceAuthorization!.MaxIpFailuresPerMinute; i++)
            Assert.False(await TryAsync(operation, $"0000000{i}"));
    }

    private async Task<bool> TryAsync(Operation operation, string userCode)
    {
        var service = Service();
        return operation switch
        {
            Operation.Verify => await service.VerifyAsync(userCode) is ValidUserCode,
            Operation.Approve => await service.ApproveAsync(userCode, Grant),
            Operation.Deny => await service.DenyAsync(userCode),
            _ => throw new ArgumentOutOfRangeException(nameof(operation)),
        };
    }

    private UserCodeRateLimiter Limiter(IEntityStorage storage) => new(
        NullLogger<UserCodeRateLimiter>.Instance,
        storage,
        _keys,
        _time,
        Microsoft.Extensions.Options.Options.Create(Options));

    private UserCodeVerificationService Service()
    {
        var requests = new Mock<IDeviceAuthorizationStorage>();
        requests
            .Setup(s => s.TryGetByUserCodeAsync(It.IsAny<string>()))
            .ReturnsAsync((string code) => code == UserCode ? (DeviceCode, _request) : null);
        requests.Setup(s => s.TryGetByDeviceCodeAsync(DeviceCode)).ReturnsAsync(_request);

        var requestInfo = new Mock<IRequestInfoProvider>();
        requestInfo.SetupGet(r => r.RemoteIpAddress).Returns(_address);

        return new UserCodeVerificationService(
            NullLogger<UserCodeVerificationService>.Instance,
            requests.Object,
            Limiter(_storage),
            new UserCodeNormalizer(Microsoft.Extensions.Options.Options.Create(Options)),
            requestInfo.Object,
            _time);
    }
}
