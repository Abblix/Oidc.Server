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
using Abblix.Oidc.Server.Common.Implementation;
using Abblix.Oidc.Server.Endpoints.Token.Grants;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.DeviceAuthorization;
using Abblix.Oidc.Server.Features.DeviceAuthorization.Interfaces;
using Abblix.Oidc.Server.Features.Storages;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Moq;
using Xunit;
using StoredLife = Abblix.Oidc.Server.Features.Storages.Proto.RateLimitGeneration;
using StoredDeviceRequest = Abblix.Oidc.Server.Features.DeviceAuthorization.DeviceAuthorizationRequest;

namespace Abblix.Oidc.Server.UnitTests.Features.DeviceAuthorization;

// Each race is produced once and deterministically, through the real handler and storage.
// Racing threads would hit the losing interleaving only sometimes.
public class LostUpdateTests
{
    private const string UserCode = "WDJB-MJHT";
    private const string DeviceCode = "device_code_abc123";
    private const string ClientIdentifier = "203.0.113.7";
    private const string RequestKey = "device:request:device_code_abc123";
    private const string UserCodeKey = "device:user-code:WDJB-MJHT";

    private readonly DateTimeOffset _now = new(2026, 1, 1, 12, 0, 0, TimeSpan.Zero);

    private static IEntityStorage RealStorage(IDistributedCache cache)
        => new DistributedCacheStorage(cache, new ProtobufSerializer());

    private static IDistributedCache RealCache()
        => new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));

    [Fact]
    public async Task AnApprovalLandingInsideAPoll_IsNotLost()
    {
        var cache = RealCache();
        var storage = new LetsAnotherCallerIn(RealStorage(cache), RequestKey);
        var devices = DeviceStorageOver(storage.Storage);

        await devices.StoreAsync(SingleIssuer.Tenant, DeviceCode, NewRequest(), TimeSpan.FromMinutes(5));

        storage.OnNextReadOf(async () =>
        {
            var approving = DeviceStorageOver(RealStorage(cache));
            var (reference, request) = (await approving.TryGetByUserCodeAsync(SingleIssuer.Tenant, UserCode))!.Value;
            request.Status = DeviceAuthorizationStatus.Authorized;

            // The status and the grant together, which is what approval writes: a record saying approved
            // with nothing to issue from is a different state, handled by an arm of its own.
            request.AuthorizedGrant = new AuthorizedGrant(
                new AuthSession("a-user", "a-session", _now, "device"),
                new AuthorizationContext("a-client", [Scopes.OpenId], null));

            await approving.UpdateAsync(SingleIssuer.Tenant, reference, request, TimeSpan.FromMinutes(5));
        });

        var result = await DeviceHandlerOver(devices, RealStorage(cache)).AuthorizeAsync(
            SingleIssuer.Tenant,
            new TokenRequest { DeviceCode = DeviceCode },
            new ClientInfo("a-client"),
            Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.Equal("a-client", grant.Context.ClientId);

        Assert.Null(await grant.Redemption!.SpendAsync(SingleIssuer.Tenant, new ClientInfo("a-client")));
        Assert.Null(await DeviceStorageOver(RealStorage(cache)).TryGetByDeviceCodeAsync(SingleIssuer.Tenant, DeviceCode));
    }

    // RFC 8628 section 5.1 sizes a short user code against the number of attempts allowed,
    // so a lost count hands a guesser free attempts.
    [Fact]
    public async Task TwoFailuresArrivingTogether_AreBothCounted()
    {
        var cache = RealCache();
        var firstAttemptKey = new EntityStorageKeyFactory()
            .UserCodeRateLimitAttemptKey(SingleIssuer.Tenant, UserCode, UserCodeRateLimiter.BeforeAnyVerification, attempt: 1);
        var storage = new LetsAnotherCallerIn(RealStorage(cache), firstAttemptKey);

        storage.OnNextClaimOf(() => LimiterOver(RealStorage(cache))
            .RecordFailureAsync(SingleIssuer.Tenant, UserCode, ClientIdentifier));

        await LimiterOver(storage.Storage).RecordFailureAsync(SingleIssuer.Tenant, UserCode, ClientIdentifier);

        // With the pause starting at the second failure, being told to wait is the whole claim: one
        // failure on record would let the next attempt straight through.
        var result = await LimiterOver(RealStorage(cache)).CheckAsync(SingleIssuer.Tenant, UserCode, ClientIdentifier);

        var retryAfter = Assert.IsType<UserCodeRateLimited>(result);
        Assert.Equal(TimeSpan.FromSeconds(1), retryAfter.RetryAfter);
    }

    [Fact]
    public async Task AFailureArrivingWhileACodeIsCleared_DoesNotInflateLaterCounts()
    {
        var cache = RealCache();
        var firstAttemptKey = new EntityStorageKeyFactory()
            .UserCodeRateLimitAttemptKey(SingleIssuer.Tenant, UserCode, UserCodeRateLimiter.BeforeAnyVerification, attempt: 1);
        var storage = new LetsAnotherCallerIn(RealStorage(cache), firstAttemptKey);

        // Two failures are already on record, so the clearing has a range to walk.
        await LimiterOver(RealStorage(cache)).RecordFailureAsync(SingleIssuer.Tenant, UserCode, ClientIdentifier);
        await LimiterOver(RealStorage(cache)).RecordFailureAsync(SingleIssuer.Tenant, UserCode, ClientIdentifier);

        storage.OnNextRemovalOf(() => LimiterOver(RealStorage(cache))
            .RecordFailureAsync(SingleIssuer.Tenant, UserCode, ClientIdentifier));

        await LimiterOver(storage.Storage).RecordSuccessAsync(SingleIssuer.Tenant, UserCode, ClientIdentifier);

        // Two failures since the code was verified, and the pause starts at the third: the next attempt
        // must be let through. A rung stranded above the cleared run makes these two count as three.
        var after = LimiterOver(RealStorage(cache), failuresBeforeBackoff: 3);
        await after.RecordFailureAsync(SingleIssuer.Tenant, UserCode, ClientIdentifier);
        await after.RecordFailureAsync(SingleIssuer.Tenant, UserCode, ClientIdentifier);

        Assert.Null(await after.CheckAsync(SingleIssuer.Tenant, UserCode, ClientIdentifier));
    }

    [Theory]
    [InlineData("which ladder", 0)]
    [InlineData("where the run ends", 2)]
    public async Task AFailureThatBeganBeforeACodeWasCleared_DoesNotMakeLaterCountsHigh(
        string ordering, int armOnRung)
    {
        var cache = RealCache();
        var keys = new EntityStorageKeyFactory();

        // Verified once first: only then is there a generation record for a failing caller's read to go stale against.
        await LimiterOver(RealStorage(cache)).RecordSuccessAsync(SingleIssuer.Tenant, UserCode, ClientIdentifier);

        var named = await RealStorage(cache).GetAsync<StoredLife>(
            keys.UserCodeRateLimitGenerationKey(SingleIssuer.Tenant, UserCode), removeOnRetrieval: false);
        var life = Assert.IsType<StoredLife>(named).Id;

        // Rung 2 rather than rung 1: the reader halves the range, so with two rungs taken it reads 16, 8,
        // 4 and 2, and never touches the first.
        var watched = armOnRung == 0
            ? keys.UserCodeRateLimitGenerationKey(SingleIssuer.Tenant, UserCode)
            : keys.UserCodeRateLimitAttemptKey(SingleIssuer.Tenant, UserCode, life, attempt: armOnRung);

        Assert.NotEmpty(ordering);
        var storage = new LetsAnotherCallerIn(RealStorage(cache), watched);

        await LimiterOver(RealStorage(cache)).RecordFailureAsync(SingleIssuer.Tenant, UserCode, ClientIdentifier);
        await LimiterOver(RealStorage(cache)).RecordFailureAsync(SingleIssuer.Tenant, UserCode, ClientIdentifier);

        storage.OnNextReadOf(() => LimiterOver(RealStorage(cache))
            .RecordSuccessAsync(SingleIssuer.Tenant, UserCode, ClientIdentifier));

        await LimiterOver(storage.Storage).RecordFailureAsync(SingleIssuer.Tenant, UserCode, ClientIdentifier);

        // Two failures since the code was verified, at most, and the pause starts at the third.
        var after = LimiterOver(RealStorage(cache), failuresBeforeBackoff: 3);
        await after.RecordFailureAsync(SingleIssuer.Tenant, UserCode, ClientIdentifier);
        await after.RecordFailureAsync(SingleIssuer.Tenant, UserCode, ClientIdentifier);

        Assert.Null(await after.CheckAsync(SingleIssuer.Tenant, UserCode, ClientIdentifier));
    }

    private DeviceAuthorizationStorage DeviceStorageOver(IEntityStorage storage)
        => new(
            NullLogger<DeviceAuthorizationStorage>.Instance,
            TestFingerprints.Instance,
            storage,
            DeviceKeys(),
            new FakeTimeProvider(_now));

    private DeviceCodeGrantHandler DeviceHandlerOver(
        IDeviceAuthorizationStorage devices, IEntityStorage forSchedule)
        => new(
            NullLogger<DeviceCodeGrantHandler>.Instance,
            devices,
            new PollScheduleStore(forSchedule),
            new EntityStorageKeyFactory(),
            StubAuthorizationDetailsPolicy.Accepting,
            new FakeTimeProvider(_now),
            Options.Create(new OidcOptions { DeviceAuthorization = DeviceOptions() }));

    private UserCodeRateLimiter LimiterOver(IEntityStorage storage, int failuresBeforeBackoff = 2)
        => new(
            NullLogger<UserCodeRateLimiter>.Instance,
            TestFingerprints.Instance,
            storage,
            new EntityStorageKeyFactory(),
            new FakeTimeProvider(_now),
            Options.Create(new OidcOptions
            {
                DeviceAuthorization = new DeviceAuthorizationOptions
                {
                    CodeLifetime = TimeSpan.FromMinutes(5),
                    PollingInterval = TimeSpan.FromSeconds(5),
                    DeviceCodeLength = 32,
                    UserCodeLength = 8,
                    VerificationUri = new Uri("https://auth.example.com/device"),

                    // Where the pause starts decides what a row can tell apart by asking whether the
                    // next attempt is let through.
                    MaxFailuresBeforeBackoff = failuresBeforeBackoff,
                },
            }));

    private static IEntityStorageKeyFactory DeviceKeys()
    {
        var keyFactory = new Mock<IEntityStorageKeyFactory>(MockBehavior.Loose);
        keyFactory.Setup(f => f.DeviceAuthorizationRequestKey(TestTenant.Matched, DeviceCode)).Returns(RequestKey);
        keyFactory.Setup(f => f.DeviceAuthorizationUserCodeKey(TestTenant.Matched, UserCode)).Returns(UserCodeKey);
        return keyFactory.Object;
    }

    private static DeviceAuthorizationOptions DeviceOptions() => new()
    {
        CodeLifetime = TimeSpan.FromMinutes(5),
        PollingInterval = TimeSpan.FromSeconds(5),
        DeviceCodeLength = 32,
        UserCodeLength = 8,
        VerificationUri = new Uri("https://auth.example.com/device"),
    };

    private StoredDeviceRequest NewRequest() => new("a-client", [Scopes.OpenId], null, UserCode)
    {
        Status = DeviceAuthorizationStatus.Pending,
        ExpiresAt = _now.AddMinutes(5),
    };
}
