// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Threading.Tasks;
using Abblix.Oidc.Server;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Implementation;
using Abblix.Oidc.Server.Features.DeviceAuthorization;
using Abblix.Oidc.Server.Features.Storages;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Abblix.Utils;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.DeviceAuthorization;

// A success clears the per-code count but not the per-address one: an attacker who lands one valid code
// must not reset the cross-code budget (RFC 8628 section 5.1 asks for user code rate limiting).
public class UserCodeRateLimiterTests
{
    private const string UserCode = "WDJB-MJHT";
    private const string OtherUserCode = "BDWD-HJKL";
    private const string ClientIdentifier = "203.0.113.7";

    private const string CallerField = "ClientIdentifier";

    private static readonly TimeSpan CodeLifetime = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan RateLimitWindow = TimeSpan.FromMinutes(1);
    private static readonly TimeSpan OneTick = TimeSpan.FromTicks(1);

    private readonly DateTimeOffset _now = new(2026, 1, 1, 12, 0, 0, TimeSpan.Zero);
    private readonly FakeTimeProvider _time;
    private readonly IEntityStorage _storage;
    private readonly RecordingLoggerFactory _logs = new();
    private readonly UserCodeRateLimiter _rateLimiter;

    public UserCodeRateLimiterTests()
    {
        _time = new FakeTimeProvider(_now);
        // The protobuf serializer, as in a deployment: it writes a zero as no bytes and reads empty as no record,
        // so a stored zero and a missing record are one state here.
        _storage = new DistributedCacheStorage(
            new MemoryDistributedCache(
                Options.Create(new MemoryDistributedCacheOptions { Clock = new StoreClock(_time) })),
            new ProtobufSerializer());

        _rateLimiter = new UserCodeRateLimiter(
            _logs.CreateLogger<UserCodeRateLimiter>(),
            TestFingerprints.Instance,
            _storage,
            new EntityStorageKeyFactory(),
            _time,
            Options.Create(new OidcOptions { DeviceAuthorization = DeviceOptions() }));
    }

    private static DeviceAuthorizationOptions DeviceOptions() => new()
    {
        CodeLifetime = CodeLifetime,
        PollingInterval = TimeSpan.FromSeconds(5),
        DeviceCodeLength = 32,
        UserCodeLength = 8,
        VerificationUri = new Uri("https://auth.example.com/device"),
        MaxFailuresBeforeBackoff = 3,
        MaxAddressFailuresPerWindow = 10,
        RateLimitWindow = RateLimitWindow,
        MaxBackoffDuration = TimeSpan.FromHours(1),
        RateLimitRetention = TimeSpan.FromMinutes(2),
    };

    [Fact]
    public async Task TwoFailures_StillLetTheNextAttemptThrough()
    {
        await Fail(2);

        Assert.Null(await _rateLimiter.CheckAsync(SingleIssuer.Tenant, UserCode, ClientIdentifier));
    }

    // Stops short of the attempt cap: from there the answer is the code's remaining life, not a pause.
    [Theory]
    [InlineData(3, 1)]
    [InlineData(4, 2)]
    public async Task TheBackoffDoublesWithEachFailure(int failures, int expectedSeconds)
    {
        await Fail(failures);

        var result = await _rateLimiter.CheckAsync(SingleIssuer.Tenant, UserCode, ClientIdentifier);

        var retryAfter = Assert.IsType<UserCodeRateLimited>(result);
        Assert.Equal(TimeSpan.FromSeconds(expectedSeconds), retryAfter.RetryAfter);
    }

    [Theory]
    [InlineData(4, false)]
    [InlineData(5, true)]
    public async Task ACodeWhoseAttemptsAreSpent_IsRefusedForTheRestOfItsLife(int failures, bool spent)
    {
        await Fail(failures);

        var result = await _rateLimiter.CheckAsync(SingleIssuer.Tenant, UserCode, ClientIdentifier);

        var retryAfter = Assert.IsType<UserCodeRateLimited>(result);
        Assert.Equal(spent, retryAfter.RetryAfter >= TimeSpan.FromMinutes(5));
    }

    // The first attempt falls inside the code's life, so counting from it never ends before the code does.
    [Fact]
    public async Task TheRemainingLifeOfASpentCode_IsCountedFromItsFirstAttempt()
    {
        await Fail(1);
        _time.Advance(TimeSpan.FromMinutes(2));
        await Fail(4);

        var result = await _rateLimiter.CheckAsync(SingleIssuer.Tenant, UserCode, ClientIdentifier);

        // Five minutes of life from the first attempt, two of them already gone.
        var retryAfter = Assert.IsType<UserCodeRateLimited>(result);
        Assert.Equal(TimeSpan.FromMinutes(3), retryAfter.RetryAfter);
    }

    // Half a second in, not one: what is left of the pause then differs from the time elapsed and from the whole.
    [Fact]
    public async Task TheWait_IsWhatIsLeftOfThePause()
    {
        // The fourth failure earns two seconds.
        await Fail(4);
        _time.Advance(TimeSpan.FromMilliseconds(500));

        var result = await _rateLimiter.CheckAsync(SingleIssuer.Tenant, UserCode, ClientIdentifier);

        var retryAfter = Assert.IsType<UserCodeRateLimited>(result);
        Assert.Equal(TimeSpan.FromMilliseconds(1500), retryAfter.RetryAfter);
    }

    [Fact]
    public async Task ThePause_IsMeasuredFromTheAttemptThatEarnedIt()
    {
        await Fail(3);
        _time.Advance(TimeSpan.FromSeconds(10));
        await Fail(1);

        var result = await _rateLimiter.CheckAsync(SingleIssuer.Tenant, UserCode, ClientIdentifier);

        // Two seconds from the fourth failure, which has only just happened.
        var retryAfter = Assert.IsType<UserCodeRateLimited>(result);
        Assert.Equal(TimeSpan.FromSeconds(2), retryAfter.RetryAfter);
    }

    [Fact]
    public async Task WaitingOutTheBackoff_LetsTheNextAttemptThrough()
    {
        await Fail(3);
        _time.Advance(TimeSpan.FromSeconds(1));

        Assert.Null(await _rateLimiter.CheckAsync(SingleIssuer.Tenant, UserCode, ClientIdentifier));
    }

    [Fact]
    public async Task TheBackoffBelongsToOneCode()
    {
        await Fail(5);

        Assert.Null(await _rateLimiter.CheckAsync(SingleIssuer.Tenant, OtherUserCode, ClientIdentifier));
    }

    [Fact]
    public async Task AVerifiedCode_ForgetsItsFailures()
    {
        await Fail(5);
        await _rateLimiter.RecordSuccessAsync(SingleIssuer.Tenant, UserCode, ClientIdentifier);

        Assert.Null(await _rateLimiter.CheckAsync(SingleIssuer.Tenant, UserCode, ClientIdentifier));
    }

    // A user code approves a device, so a log record may identify it only by fingerprint.
    [Fact]
    public async Task TheRecordsOfACode_NameItOnlyByFingerprint()
    {
        await Fail(4);
        await _rateLimiter.CheckAsync(SingleIssuer.Tenant, UserCode, ClientIdentifier);
        await Fail(1);
        await _rateLimiter.CheckAsync(SingleIssuer.Tenant, UserCode, ClientIdentifier);
        await _rateLimiter.RecordSuccessAsync(SingleIssuer.Tenant, UserCode, ClientIdentifier);

        Assert.Contains(_logs.Entries,
            entry => entry.EventId.Id == LogEvents.Device.UserCodeRateLimiter.UserCodeRateLimited);
        Assert.Contains(_logs.Entries,
            entry => entry.EventId.Id == LogEvents.Device.UserCodeRateLimiter.UserCodeAttemptsSpent);
        Assert.All(_logs.Entries, entry => Assert.DoesNotContain(UserCode, entry.Message));
        Assert.Contains(_logs.Entries, entry => entry.Message.Contains(TestFingerprints.Instance.Of(UserCode).ToString()));
    }

    // Success starts a new generation instead of removing records, so a failure written to the old one
    // would be invisible, and a test of forgetting alone would not notice.
    [Fact]
    public async Task AVerifiedCode_CountsTheFailuresThatComeAfter()
    {
        await Fail(5);
        await _rateLimiter.RecordSuccessAsync(SingleIssuer.Tenant, UserCode, ClientIdentifier);

        await Fail(3);

        Assert.NotNull(await _rateLimiter.CheckAsync(SingleIssuer.Tenant, UserCode, ClientIdentifier));
    }

    // Ten distinct codes, so only the per-address count has seen all the failures.
    [Fact]
    public async Task AVerifiedCode_DoesNotForgetTheAddressBudget()
    {
        for (var i = 0; i < 10; i++)
            await _rateLimiter.RecordFailureAsync(SingleIssuer.Tenant, $"CODE-{i:0000}", ClientIdentifier);

        await _rateLimiter.RecordSuccessAsync(SingleIssuer.Tenant, UserCode, ClientIdentifier);

        var result = await _rateLimiter.CheckAsync(SingleIssuer.Tenant, UserCode, ClientIdentifier);

        var retryAfter = Assert.IsType<UserCodeRateLimited>(result);
        Assert.True(retryAfter.RetryAfter > TimeSpan.Zero);
    }

    [Theory]
    [InlineData(9, false)]
    [InlineData(10, true)]
    public async Task TheAddressCapIsReachedAtTheConfiguredCount(int failures, bool refused)
    {
        for (var i = 0; i < failures; i++)
            await _rateLimiter.RecordFailureAsync(SingleIssuer.Tenant, $"CODE-{i:0000}", ClientIdentifier);

        var result = await _rateLimiter.CheckAsync(SingleIssuer.Tenant, OtherUserCode, ClientIdentifier);

        Assert.Equal(refused, result is not null);
    }

    [Theory]
    [InlineData(20, 40)]
    [InlineData(50, 10)]
    public async Task ARefusalByTheAddressCap_WaitsOutTheWindowAndNoLonger(int secondsIn, int secondsLeft)
    {
        _time.Advance(TimeSpan.FromSeconds(secondsIn));

        for (var i = 0; i < 10; i++)
            await _rateLimiter.RecordFailureAsync(SingleIssuer.Tenant, $"CODE-{i:0000}", ClientIdentifier);

        var result = await _rateLimiter.CheckAsync(SingleIssuer.Tenant, OtherUserCode, ClientIdentifier);

        var retryAfter = Assert.IsType<UserCodeRateLimited>(result);
        Assert.Equal(TimeSpan.FromSeconds(secondsLeft), retryAfter.RetryAfter);
    }

    [Theory]
    [InlineData(20, 40)]
    [InlineData(50, 10)]
    public async Task ARefusalByTheServersBudget_WaitsOutTheWindow(int secondsIn, int secondsLeft)
    {
        var limiter = LimiterWith(options => options.MaxFailedAttemptsPerWindow = 3);
        _time.Advance(TimeSpan.FromSeconds(secondsIn));

        for (var i = 0; i < 3; i++)
            await limiter.RecordFailureAsync(SingleIssuer.Tenant, $"CODE-{i:0000}", $"203.0.113.{i + 1}");

        var result = await limiter.CheckAsync(SingleIssuer.Tenant, OtherUserCode, "198.51.100.23");

        var retryAfter = Assert.IsType<UserCodeRateLimited>(result);
        Assert.Equal(TimeSpan.FromSeconds(secondsLeft), retryAfter.RetryAfter);
    }

    [Fact]
    public async Task ASpentCode_StaysSpentForItsWholeLife()
    {
        await Fail(5);
        _time.Advance(CodeLifetime - OneTick);

        Assert.NotNull(await _rateLimiter.CheckAsync(SingleIssuer.Tenant, UserCode, ClientIdentifier));
    }

    [Fact]
    public async Task ASpentCode_IsForgivenOnceItsRecordsHaveAged()
    {
        await Fail(5);
        _time.Advance(CodeLifetime + OneTick);

        Assert.Null(await _rateLimiter.CheckAsync(SingleIssuer.Tenant, UserCode, ClientIdentifier));
    }

    [Fact]
    public async Task AVerifiedCode_StaysForgivenForTheCodesWholeLife()
    {
        await Fail(5);
        await _rateLimiter.RecordSuccessAsync(SingleIssuer.Tenant, UserCode, ClientIdentifier);
        _time.Advance(CodeLifetime - OneTick);

        Assert.Null(await _rateLimiter.CheckAsync(SingleIssuer.Tenant, UserCode, ClientIdentifier));
    }

    [Fact]
    public async Task AVerifiedCode_ForgetsItsFailures_EvenWhenItsHistoryOutlivesTheRecordNamingIt()
    {
        await Fail(5);
        await _rateLimiter.RecordSuccessAsync(SingleIssuer.Tenant, UserCode, ClientIdentifier);

        // Failures in the life just started, written late enough in it to outlive the record that named it.
        _time.Advance(CodeLifetime - TimeSpan.FromMinutes(1));
        await Fail(5);

        // Past the record's own end, while those failures are still stored.
        _time.Advance(TimeSpan.FromMinutes(2));
        await _rateLimiter.RecordSuccessAsync(SingleIssuer.Tenant, UserCode, ClientIdentifier);

        Assert.Null(await _rateLimiter.CheckAsync(SingleIssuer.Tenant, UserCode, ClientIdentifier));
    }

    [Fact]
    public async Task ASpentCode_StaysSpent_AfterTheRecordNamingItsLifeWouldHaveExpired()
    {
        await _rateLimiter.RecordSuccessAsync(SingleIssuer.Tenant, UserCode, ClientIdentifier);

        // Late in the life the verification started, so the rungs outlast a record kept for one lifetime.
        _time.Advance(CodeLifetime - TimeSpan.FromMinutes(1));
        await Fail(5);

        Assert.NotNull(await _rateLimiter.CheckAsync(SingleIssuer.Tenant, UserCode, ClientIdentifier));

        // Past that record's own end, with the rungs it names still stored.
        _time.Advance(TimeSpan.FromMinutes(2));

        Assert.NotNull(await _rateLimiter.CheckAsync(SingleIssuer.Tenant, UserCode, ClientIdentifier));
    }

    [Fact]
    public async Task TheAddressCap_HoldsForTheWholeWindow()
    {
        for (var i = 0; i < 10; i++)
            await _rateLimiter.RecordFailureAsync(SingleIssuer.Tenant, $"CODE-{i:0000}", ClientIdentifier);

        _time.Advance(RateLimitWindow - OneTick);

        Assert.NotNull(await _rateLimiter.CheckAsync(SingleIssuer.Tenant, OtherUserCode, ClientIdentifier));
    }

    [Fact]
    public async Task TheServersBudget_HoldsForTheWholeWindow()
    {
        var limiter = LimiterWith(options => options.MaxFailedAttemptsPerWindow = 3);

        for (var i = 0; i < 3; i++)
            await limiter.RecordFailureAsync(SingleIssuer.Tenant, $"CODE-{i:0000}", $"203.0.113.{i + 1}");

        _time.Advance(RateLimitWindow - OneTick);

        Assert.NotNull(await limiter.CheckAsync(SingleIssuer.Tenant, OtherUserCode, "198.51.100.23"));
    }

    [Fact]
    public async Task AnAllowanceAsLargeAsTheLadder_IsStillSpent()
    {
        var limiter = LimiterWith(options =>
        {
            options.MaxUserCodeAttempts = UserCodeRateLimiter.AttemptLadderLength;
            options.MaxFailuresBeforeBackoff = UserCodeRateLimiter.AttemptLadderLength + 1;
        });

        for (var i = 0; i < UserCodeRateLimiter.AttemptLadderLength; i++)
            await limiter.RecordFailureAsync(SingleIssuer.Tenant, UserCode, $"203.0.113.{i + 1}");

        Assert.NotNull(await limiter.CheckAsync(SingleIssuer.Tenant, UserCode, "198.51.100.23"));
    }

    [Fact]
    public async Task ReadingTheCap_DoesNotSpendIt()
    {
        for (var i = 0; i < 10; i++)
            await _rateLimiter.RecordFailureAsync(SingleIssuer.Tenant, $"CODE-{i:0000}", ClientIdentifier);

        Assert.NotNull(await _rateLimiter.CheckAsync(SingleIssuer.Tenant, OtherUserCode, ClientIdentifier));
        Assert.NotNull(await _rateLimiter.CheckAsync(SingleIssuer.Tenant, OtherUserCode, ClientIdentifier));
    }

    [Fact]
    public async Task ANewWindow_LetsAttemptsThroughAgain()
    {
        for (var i = 0; i < 10; i++)
            await _rateLimiter.RecordFailureAsync(SingleIssuer.Tenant, $"CODE-{i:0000}", ClientIdentifier);

        _time.Advance(TimeSpan.FromMinutes(1));

        Assert.Null(await _rateLimiter.CheckAsync(SingleIssuer.Tenant, OtherUserCode, ClientIdentifier));
    }

    [Fact]
    public async Task FailuresPastTheCap_AreStillReported()
    {
        for (var i = 0; i < 10; i++)
            await _rateLimiter.RecordFailureAsync(SingleIssuer.Tenant, $"CODE-{i:0000}", ClientIdentifier);

        // Two past the cap rather than one, so the row needs the overflow itself: with one, a later edit
        // that fills the ladder one short would leave it testing the ordinary path and still passing.
        _logs.Entries.Clear();
        await _rateLimiter.RecordFailureAsync(SingleIssuer.Tenant, "CODE-OVER-1", ClientIdentifier);
        await _rateLimiter.RecordFailureAsync(SingleIssuer.Tenant, "CODE-OVER-2", ClientIdentifier);

        Assert.Equal(
            2,
            _logs.Entries.Count(
                entry => entry.EventId.Id == LogEvents.Device.UserCodeRateLimiter.BruteForceDetected));
    }

    [Fact]
    public async Task TheAddressCapBelongsToOneAddress()
    {
        for (var i = 0; i < 10; i++)
            await _rateLimiter.RecordFailureAsync(SingleIssuer.Tenant, $"CODE-{i:0000}", ClientIdentifier);

        Assert.Null(await _rateLimiter.CheckAsync(SingleIssuer.Tenant, OtherUserCode, "198.51.100.23"));
    }

    // The attempt cap is raised: at the default the code is spent before the doubling pause reaches a ceiling.
    [Fact]
    public async Task ThePause_NeverExceedsTheConfiguredMaximum()
    {
        var limiter = LimiterWith(options =>
        {
            options.MaxUserCodeAttempts = 20;
            options.MaxBackoffDuration = TimeSpan.FromSeconds(10);
            options.CodeLifetime = TimeSpan.FromHours(6);
        });

        // Enough failures that the doubling has passed the ceiling.
        for (var i = 0; i < 10; i++)
            await limiter.RecordFailureAsync(SingleIssuer.Tenant, UserCode, ClientIdentifier);

        var result = await limiter.CheckAsync(SingleIssuer.Tenant, UserCode, ClientIdentifier);

        var retryAfter = Assert.IsType<UserCodeRateLimited>(result);
        Assert.Equal(TimeSpan.FromSeconds(10), retryAfter.RetryAfter);
    }

    [Fact]
    public async Task AnAllowanceOfOne_IsSpentByTheFirstFailure()
    {
        var limiter = LimiterWith(options =>
        {
            options.MaxUserCodeAttempts = 1;
            options.MaxFailuresBeforeBackoff = UserCodeRateLimiter.AttemptLadderLength + 1;
        });

        await limiter.RecordFailureAsync(SingleIssuer.Tenant, UserCode, ClientIdentifier);

        Assert.NotNull(await limiter.CheckAsync(SingleIssuer.Tenant, UserCode, ClientIdentifier));
    }

    [Fact]
    public async Task APauseStartingAtTheSecondFailure_IsNotStartedByTheFirst()
    {
        var limiter = LimiterWith(options => options.MaxFailuresBeforeBackoff = 2);

        await limiter.RecordFailureAsync(SingleIssuer.Tenant, UserCode, ClientIdentifier);

        Assert.Null(await limiter.CheckAsync(SingleIssuer.Tenant, UserCode, ClientIdentifier));
    }

    [Fact]
    public async Task AFractionalPauseCeiling_IsKeptAsConfigured()
    {
        var limiter = LimiterWith(options =>
        {
            options.MaxUserCodeAttempts = 20;
            options.MaxBackoffDuration = TimeSpan.FromMilliseconds(2500);
            options.CodeLifetime = TimeSpan.FromHours(6);
        });

        // The fifth failure earns four seconds, above the ceiling.
        for (var i = 0; i < 5; i++)
            await limiter.RecordFailureAsync(SingleIssuer.Tenant, UserCode, ClientIdentifier);

        var result = await limiter.CheckAsync(SingleIssuer.Tenant, UserCode, ClientIdentifier);

        var retryAfter = Assert.IsType<UserCodeRateLimited>(result);
        Assert.Equal(TimeSpan.FromMilliseconds(2500), retryAfter.RetryAfter);
    }

    [Fact]
    public async Task GuessingAtOneCode_IsReportedFromTheFailureThatStartsItsPause()
    {
        // Distinct sources, so only the count against the code can raise the report.
        await _rateLimiter.RecordFailureAsync(SingleIssuer.Tenant, UserCode, "203.0.113.1");
        await _rateLimiter.RecordFailureAsync(SingleIssuer.Tenant, UserCode, "203.0.113.2");

        Assert.DoesNotContain(
            _logs.Entries,
            entry => entry.EventId.Id == LogEvents.Device.UserCodeRateLimiter.BruteForceDetected);

        await _rateLimiter.RecordFailureAsync(SingleIssuer.Tenant, UserCode, "203.0.113.3");

        Assert.Contains(
            _logs.Entries,
            entry => entry.EventId.Id == LogEvents.Device.UserCodeRateLimiter.BruteForceDetected);
    }

    [Fact]
    public async Task TheReportOfGuessing_SaysWhichCountIsWhich()
    {
        // Reported for the source rather than for the code, so the two counts differ where a swap shows.
        var limiter = LimiterWith(options => options.MaxAddressFailuresPerWindow = 3);

        await limiter.RecordFailureAsync(SingleIssuer.Tenant, OtherUserCode, ClientIdentifier);
        await limiter.RecordFailureAsync(SingleIssuer.Tenant, OtherUserCode, ClientIdentifier);
        await limiter.RecordFailureAsync(SingleIssuer.Tenant, UserCode, ClientIdentifier);

        var report = Assert.Single(
            _logs.Entries,
            entry => entry.EventId.Id == LogEvents.Device.UserCodeRateLimiter.BruteForceDetected);

        Assert.Equal(1, report.Value("UserCodeFailures"));
        Assert.Equal(3, report.Value("AddressFailures"));
    }

    private UserCodeRateLimiter LimiterWith(Action<DeviceAuthorizationOptions> configure)
    {
        var deviceOptions = DeviceOptions();
        configure(deviceOptions);

        return new UserCodeRateLimiter(
            _logs.CreateLogger<UserCodeRateLimiter>(),
            TestFingerprints.Instance,
            _storage,
            new EntityStorageKeyFactory(),
            _time,
            Options.Create(new OidcOptions { DeviceAuthorization = deviceOptions }));
    }

    private async Task Fail(int times)
    {
        for (var i = 0; i < times; i++)
            await _rateLimiter.RecordFailureAsync(SingleIssuer.Tenant, UserCode, ClientIdentifier);
    }

    // A name an address could take would share a real sender's allowance with every unseen caller,
    // and some stores refuse spaces or control characters in a key.
    [Fact]
    public void TheNameUnseenAttemptsShare_IsNoAddressAndNoStoreRefusesIt()
    {
        Assert.False(IPAddress.TryParse(UserCodeRateLimiter.SourceNotSeen, out _));
        Assert.DoesNotContain(UserCodeRateLimiter.SourceNotSeen, char.IsWhiteSpace);
        Assert.DoesNotContain(UserCodeRateLimiter.SourceNotSeen, char.IsControl);
    }

    // Which limit refused is read from the log: the address cap and the server budget answer with the same shape.
    [Fact]
    public async Task AnUnseenAttempt_SpendsTheAllowanceOfThatVeryName()
    {
        var limiter = LimiterWith(options => options.MaxAddressFailuresPerWindow = 1);

        await limiter.RecordUnknownCodeAsync(SingleIssuer.Tenant, null);

        var underThatName = await limiter.CheckAsync(SingleIssuer.Tenant, UserCode, UserCodeRateLimiter.SourceNotSeen);

        Assert.NotNull(underThatName);
        Assert.Contains(
            _logs.Entries,
            entry => entry.EventId.Id == LogEvents.Device.UserCodeRateLimiter.AddressCapReached);
    }

    [Fact]
    public async Task EveryRecordNamingTheCaller_NamesTheCallerTheSameWay()
    {
        await AssertRecordsName(UserCode, null, UserCodeRateLimiter.SourceNotSeen);
        await AssertRecordsName(OtherUserCode, ClientIdentifier, ClientIdentifier);
    }

    private async Task AssertRecordsName(string userCode, string? clientIdentifier, string expected)
    {
        var limiter = LimiterWith(options => options.MaxAddressFailuresPerWindow = 1);
        _logs.Entries.Clear();

        await limiter.RecordFailureAsync(SingleIssuer.Tenant, userCode, clientIdentifier);
        await limiter.CheckAsync(SingleIssuer.Tenant, userCode, clientIdentifier);
        await limiter.RecordSuccessAsync(SingleIssuer.Tenant, userCode, clientIdentifier);

        int[] naming =
        [
            LogEvents.Device.UserCodeRateLimiter.BruteForceDetected,
            LogEvents.Device.UserCodeRateLimiter.AddressCapReached,
            LogEvents.Device.UserCodeRateLimiter.UserCodeVerified,
        ];

        foreach (var eventId in naming)
        {
            var record = Assert.Single(_logs.Entries, entry => entry.EventId.Id == eventId);

            Assert.Equal(expected, record.Value(CallerField));
        }
    }
}
