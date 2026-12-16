// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Net;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Implementation;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Features.DeviceAuthorization;
using Abblix.Oidc.Server.Features.DeviceAuthorization.Interfaces;
using Abblix.Oidc.Server.Features.Storages;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Moq;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.DeviceAuthorization;

// The real service over the real limiter: which attempts are charged to a code is decided between the two.
public class UserCodeVerificationServiceRateLimitTests
{
    // Digits, because the alphabet a deployment gets by default is digits and normalization drops every
    // character outside it - a letter code would arrive here as an empty string.
    private const string TheCode = "12345678";
    private const string Address = "203.0.113.7";

    private readonly DateTimeOffset _now = new(2026, 1, 1, 12, 0, 20, TimeSpan.Zero);
    // Where a deployment sends these records: its serializer tries this one first, and this one writes a number
    // of zero as nothing and reads nothing back as an absent record, where the readable one keeps the two apart.
    private readonly IEntityStorage _rateLimitStore = new DistributedCacheStorage(
        new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions())),
        new ProtobufSerializer());

    private static DeviceAuthorizationOptions DeviceOptions() => new()
    {
        CodeLifetime = TimeSpan.FromMinutes(5),
        PollingInterval = TimeSpan.FromSeconds(5),
        DeviceCodeLength = 32,
        UserCodeLength = 8,
        VerificationUri = new Uri("https://auth.example.com/device"),
        MaxUserCodeAttempts = 5,
        // Above the per-code allowance, so the growing pause cannot answer before the allowance does and
        // these rows measure the allowance they are named for.
        MaxFailuresBeforeBackoff = 6,
        MaxAddressFailuresPerWindow = 100,
        RateLimitWindow = TimeSpan.FromMinutes(1),
        MaxBackoffDuration = TimeSpan.FromHours(1),
        RateLimitRetention = TimeSpan.FromMinutes(2),
    };

    private UserCodeVerificationService ServiceOver(
        DeviceAuthorizationRequest? request,
        string? address = Address,
        Action<DeviceAuthorizationOptions>? configure = null)
    {
        var reference = new DeviceAuthorizationReference("device-record");
        var deviceStorage = new Mock<IDeviceAuthorizationStorage>(MockBehavior.Loose);
        deviceStorage
            .Setup(s => s.TryGetByUserCodeAsync(TestTenant.Matched, TheCode))
            .ReturnsAsync(request == null ? null : (reference, request));

        // Approval re-reads the record by its reference before writing; without this setup it refuses regardless
        // of the limits.
        deviceStorage
            .Setup(s => s.TryGetAsync(TestTenant.Matched, reference))
            .ReturnsAsync(request);

        var requestInfo = new Mock<IRequestInfoProvider>(MockBehavior.Loose);
        requestInfo.Setup(p => p.RemoteIpAddress).Returns(address is null ? null : IPAddress.Parse(address));

        var deviceOptions = DeviceOptions();
        configure?.Invoke(deviceOptions);
        var options = Options.Create(new OidcOptions { DeviceAuthorization = deviceOptions });

        return new UserCodeVerificationService(
            NullLogger<UserCodeVerificationService>.Instance,
            deviceStorage.Object,
            new UserCodeRateLimiter(
                NullLogger<UserCodeRateLimiter>.Instance,
                TestFingerprints.Instance,
                _rateLimitStore,
                new EntityStorageKeyFactory(),
                new FakeTimeProvider(_now),
                options),
            new UserCodeNormalizer(options),
            requestInfo.Object,
            new FakeTimeProvider(_now));
    }

    private DeviceAuthorizationRequest PendingCode() =>
        new("a-client", [Scopes.OpenId], null, TheCode) { ExpiresAt = _now.AddMinutes(5) };

    // A refusal that says nothing about the typed value discloses nothing, so it may say how long to wait.
    [Fact]
    public async Task ARefusalThatIsNotAboutTheCode_SaysHowLongToWait()
    {
        for (var i = 0; i < 100; i++)
        {
            var guessing = ServiceOver(null, address: "203.0.113." + (i % 250 + 1));
            await guessing.VerifyAsync(SingleIssuer.Tenant, "9999" + i.ToString("0000"));
        }

        var result = await ServiceOver(PendingCode(), address: "198.51.100.23").VerifyAsync(SingleIssuer.Tenant, TheCode);

        var limited = Assert.IsType<TooManyUserCodeAttempts>(result);
        Assert.Equal(TimeSpan.FromSeconds(40), limited.RetryAfter);
    }

    // Naming the pause would tell a guesser the value is a real code, so it answers like an unknown one.
    [Fact]
    public async Task ARefusalByTheGrowingPause_LooksLikeAnUnknownCode()
    {
        var used = PendingCode();
        used.Status = DeviceAuthorizationStatus.Authorized;
        var service = ServiceOver(used, configure: options => options.MaxFailuresBeforeBackoff = 2);

        await service.VerifyAsync(SingleIssuer.Tenant, TheCode);
        await service.VerifyAsync(SingleIssuer.Tenant, TheCode);

        Assert.IsType<InvalidUserCode>(await service.VerifyAsync(SingleIssuer.Tenant, TheCode));
    }

    [Fact]
    public async Task ARefusalByTheAddressCap_SaysHowLongToWait()
    {
        static void SmallCap(DeviceAuthorizationOptions options) => options.MaxAddressFailuresPerWindow = 3;

        for (var i = 0; i < 3; i++)
            await ServiceOver(null, configure: SmallCap).VerifyAsync(SingleIssuer.Tenant, "9999000" + i);

        var result = await ServiceOver(PendingCode(), configure: SmallCap).VerifyAsync(SingleIssuer.Tenant, TheCode);

        var limited = Assert.IsType<TooManyUserCodeAttempts>(result);
        Assert.Equal(TimeSpan.FromSeconds(40), limited.RetryAfter);
    }

    [Fact]
    public async Task AnAddressThatSpentItsAllowance_LeavesAnotherAddressItsOwn()
    {
        static void OneAttempt(DeviceAuthorizationOptions options) => options.MaxAddressFailuresPerWindow = 1;

        await ServiceOver(null, address: Address, configure: OneAttempt).VerifyAsync(SingleIssuer.Tenant, "99990000");

        var elsewhere = await ServiceOver(PendingCode(), address: "198.51.100.23", configure: OneAttempt)
            .VerifyAsync(SingleIssuer.Tenant, TheCode);

        Assert.IsType<ValidUserCode>(elsewhere);
    }

    [Fact]
    public async Task TwoAttemptsTheServerCannotSee_ShareOneAllowance()
    {
        static void OneAttempt(DeviceAuthorizationOptions options) => options.MaxAddressFailuresPerWindow = 1;

        await ServiceOver(null, address: null, configure: OneAttempt).VerifyAsync(SingleIssuer.Tenant, "99990000");

        var next = await ServiceOver(PendingCode(), address: null, configure: OneAttempt)
            .VerifyAsync(SingleIssuer.Tenant, TheCode);

        Assert.IsType<TooManyUserCodeAttempts>(next);
    }

    [Fact]
    public async Task AnAttemptTheServerCannotSee_SpendsTheServersBudget()
    {
        static void OneOfTheBudget(DeviceAuthorizationOptions options) => options.MaxFailedAttemptsPerWindow = 1;

        await ServiceOver(null, address: null, configure: OneOfTheBudget).VerifyAsync(SingleIssuer.Tenant, "99990000");

        var visible = await ServiceOver(PendingCode(), address: Address, configure: OneOfTheBudget)
            .VerifyAsync(SingleIssuer.Tenant, TheCode);

        Assert.IsType<TooManyUserCodeAttempts>(visible);
    }

    // Unseen attempts share one allowance; uncounted there, they would drain the budget that refuses everyone.
    [Fact]
    public async Task AFloodTheServerCannotSee_LeavesACallerItCanSeeAnswered()
    {
        static void SmallBudget(DeviceAuthorizationOptions options)
        {
            options.MaxAddressFailuresPerWindow = 1;
            options.MaxFailedAttemptsPerWindow = 2;
        }

        for (var i = 0; i < 4; i++)
            await ServiceOver(null, address: null, configure: SmallBudget).VerifyAsync(SingleIssuer.Tenant, "9999000" + i);

        var visible = await ServiceOver(PendingCode(), address: Address, configure: SmallBudget)
            .VerifyAsync(SingleIssuer.Tenant, TheCode);

        Assert.IsType<ValidUserCode>(visible);
    }

    // A dual-stack server reports one peer as IPv4 or as IPv4-mapped IPv6, depending on the socket.
    [Fact]
    public async Task AnAddressArrivingUnderBothForms_SpendsOneAllowance()
    {
        static void OneAttempt(DeviceAuthorizationOptions options) => options.MaxAddressFailuresPerWindow = 1;

        await ServiceOver(null, address: $"::ffff:{Address}", configure: OneAttempt).VerifyAsync(SingleIssuer.Tenant, "99990000");

        var result = await ServiceOver(PendingCode(), address: Address, configure: OneAttempt)
            .VerifyAsync(SingleIssuer.Tenant, TheCode);

        Assert.IsType<TooManyUserCodeAttempts>(result);
    }

    [Fact]
    public async Task ARefusalAboutTheCode_LooksLikeAnUnknownCode()
    {
        var used = PendingCode();
        used.Status = DeviceAuthorizationStatus.Authorized;
        var service = ServiceOver(used);

        for (var i = 0; i < 5; i++)
            await service.VerifyAsync(SingleIssuer.Tenant, TheCode);

        Assert.IsType<InvalidUserCode>(await service.VerifyAsync(SingleIssuer.Tenant, TheCode));
    }

    [Fact]
    public async Task GuessesAtACodeThatDoesNotExist_DoNotSpendTheAllowanceOfACodeIssuedLater()
    {
        var guessing = ServiceOver(null);
        for (var i = 0; i < 10; i++)
            Assert.IsType<InvalidUserCode>(await guessing.VerifyAsync(SingleIssuer.Tenant, TheCode));

        var issued = ServiceOver(PendingCode());

        Assert.IsType<ValidUserCode>(await issued.VerifyAsync(SingleIssuer.Tenant, TheCode));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task GuessesThroughApprovalOrDenial_DoNotSpendTheAllowanceOfACodeIssuedLater(bool approve)
    {
        var guessing = ServiceOver(null);
        var grant = new AuthorizedGrant(
            new AuthSession("a-user", "a-session", _now, "device"),
            new AuthorizationContext("a-client", [Scopes.OpenId], null));

        for (var i = 0; i < 10; i++)
        {
            if (approve)
                Assert.False(await guessing.ApproveAsync(SingleIssuer.Tenant, TheCode, grant));
            else
                Assert.False(await guessing.DenyAsync(SingleIssuer.Tenant, TheCode));
        }

        Assert.IsType<ValidUserCode>(await ServiceOver(PendingCode()).VerifyAsync(SingleIssuer.Tenant, TheCode));
    }

    [Fact]
    public async Task ACodeTypedWithASeparator_MeetsTheSameAllowance()
    {
        var limiter = new UserCodeRateLimiter(
            NullLogger<UserCodeRateLimiter>.Instance,
            TestFingerprints.Instance,
            _rateLimitStore,
            new EntityStorageKeyFactory(),
            new FakeTimeProvider(_now),
            Options.Create(new OidcOptions { DeviceAuthorization = DeviceOptions() }));

        for (var i = 0; i < 5; i++)
            await limiter.RecordFailureAsync(SingleIssuer.Tenant, TheCode, Address);

        Assert.IsType<InvalidUserCode>(await ServiceOver(PendingCode()).VerifyAsync(SingleIssuer.Tenant, "1234-5678"));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ApprovalAndDenial_AcceptACodeTypedWithASeparator(bool approve)
    {
        var service = ServiceOver(PendingCode());
        var grant = new AuthorizedGrant(
            new AuthSession("a-user", "a-session", _now, "device"),
            new AuthorizationContext("a-client", [Scopes.OpenId], null));

        Assert.True(approve
            ? await service.ApproveAsync(SingleIssuer.Tenant, "1234-5678", grant)
            : await service.DenyAsync(SingleIssuer.Tenant, "1234-5678"));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task DecidingACodeThatWasAlreadyDecided_AnswersFalse(bool approve)
    {
        var decided = PendingCode();
        decided.Status = DeviceAuthorizationStatus.Authorized;
        var service = ServiceOver(decided);
        var grant = new AuthorizedGrant(
            new AuthSession("a-user", "a-session", _now, "device"),
            new AuthorizationContext("a-client", [Scopes.OpenId], null));

        Assert.False(approve
            ? await service.ApproveAsync(SingleIssuer.Tenant, TheCode, grant)
            : await service.DenyAsync(SingleIssuer.Tenant, TheCode));
    }

    [Fact]
    public async Task AVerifiedValue_DoesNotCarryTheFailuresOfItsEarlierLife()
    {
        static void PauseAtThree(DeviceAuthorizationOptions options) => options.MaxFailuresBeforeBackoff = 3;

        var deviceOptions = DeviceOptions();
        PauseAtThree(deviceOptions);
        var limiter = new UserCodeRateLimiter(
            NullLogger<UserCodeRateLimiter>.Instance,
            TestFingerprints.Instance,
            _rateLimitStore,
            new EntityStorageKeyFactory(),
            new FakeTimeProvider(_now),
            Options.Create(new OidcOptions { DeviceAuthorization = deviceOptions }));

        await limiter.RecordFailureAsync(SingleIssuer.Tenant, TheCode, Address);
        await limiter.RecordFailureAsync(SingleIssuer.Tenant, TheCode, Address);

        Assert.IsType<ValidUserCode>(
            await ServiceOver(PendingCode(), configure: PauseAtThree).VerifyAsync(SingleIssuer.Tenant, TheCode));

        await limiter.RecordFailureAsync(SingleIssuer.Tenant, TheCode, Address);

        Assert.Null(await limiter.CheckAsync(SingleIssuer.Tenant, TheCode, Address));
    }

    [Fact]
    public async Task AGuessingSearchThatRotatesAddresses_RunsIntoTheServersBudget()
    {
        for (var i = 0; i < 100; i++)
        {
            var guessing = ServiceOver(null, address: "203.0.113." + (i % 250 + 1));
            Assert.IsType<InvalidUserCode>(await guessing.VerifyAsync(SingleIssuer.Tenant, "9999" + i.ToString("0000")));
        }

        // The budget is the server's, not the source's, so a fresh address with a real code is refused too,
        // and the refusal names itself because it is not about the typed value.
        var issued = ServiceOver(PendingCode(), address: "198.51.100.23");

        Assert.IsType<TooManyUserCodeAttempts>(await issued.VerifyAsync(SingleIssuer.Tenant, TheCode));
    }

    // A live pending code with the budget spent: in any other state the code's status would refuse it anyway.
    [Fact]
    public async Task ApprovingAndDenying_AreCountedLikeVerifying()
    {
        for (var i = 0; i < 100; i++)
        {
            var guessing = ServiceOver(null, address: "203.0.113." + (i % 250 + 1));
            await guessing.VerifyAsync(SingleIssuer.Tenant, "9999" + i.ToString("0000"));
        }

        var service = ServiceOver(PendingCode());

        var grant = new AuthorizedGrant(
            new AuthSession("a-user", "a-session", _now, "device"),
            new AuthorizationContext("a-client", [Scopes.OpenId], null));

        Assert.False(await service.ApproveAsync(SingleIssuer.Tenant, TheCode, grant));
        Assert.False(await service.DenyAsync(SingleIssuer.Tenant, TheCode));
    }

    [Fact]
    public async Task AGuessAtTheApprovalOrDenialStep_IsCounted()
    {
        var grant = new AuthorizedGrant(
            new AuthSession("a-user", "a-session", _now, "device"),
            new AuthorizationContext("a-client", [Scopes.OpenId], null));

        // Ninety-nine wrong values through approval and denial, which is one short of the budget.
        for (var i = 0; i < 99; i++)
        {
            var guessing = ServiceOver(null, address: "203.0.113." + (i % 250 + 1));
            if (i % 2 == 0)
                await guessing.ApproveAsync(SingleIssuer.Tenant, "9999" + i.ToString("0000"), grant);
            else
                await guessing.DenyAsync(SingleIssuer.Tenant, "9999" + i.ToString("0000"));
        }

        // One more through verification spends it, which can only happen if the ninety-nine were counted.
        var last = ServiceOver(null, address: "198.51.100.1");
        await last.VerifyAsync(SingleIssuer.Tenant, "88888888");

        var issued = ServiceOver(PendingCode(), address: "198.51.100.23");

        Assert.IsType<TooManyUserCodeAttempts>(await issued.VerifyAsync(SingleIssuer.Tenant, TheCode));
    }

    [Theory]
    [InlineData("already used", true)]
    [InlineData("expired", true)]
    [InlineData("already used", false)]
    [InlineData("expired", false)]
    public async Task DecidingACodeThatCannotBeDecided_SpendsThatCodesAllowance(string state, bool approve)
    {
        var request = PendingCode();
        switch (state)
        {
            case "already used":
                request.Status = DeviceAuthorizationStatus.Authorized;
                break;
            case "expired":
                request.ExpiresAt = _now.AddMinutes(-1);
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(state), state, null);
        }

        var service = ServiceOver(request);
        var grant = new AuthorizedGrant(
            new AuthSession("a-user", "a-session", _now, "device"),
            new AuthorizationContext("a-client", [Scopes.OpenId], null));

        for (var i = 0; i < 5; i++)
        {
            if (approve)
                await service.ApproveAsync(SingleIssuer.Tenant, TheCode, grant);
            else
                await service.DenyAsync(SingleIssuer.Tenant, TheCode);
        }

        var limiter = new UserCodeRateLimiter(
            NullLogger<UserCodeRateLimiter>.Instance,
            TestFingerprints.Instance,
            _rateLimitStore,
            new EntityStorageKeyFactory(),
            new FakeTimeProvider(_now),
            Options.Create(new OidcOptions { DeviceAuthorization = DeviceOptions() }));

        var refusal = Assert.IsType<UserCodeRateLimited>(await limiter.CheckAsync(SingleIssuer.Tenant, TheCode, Address));
        Assert.True(refusal.AboutThisCode);
    }

    [Fact]
    public async Task AttemptsAgainstACodeThatExists_SpendItsAllowance()
    {
        var used = PendingCode();
        used.Status = DeviceAuthorizationStatus.Authorized;
        var service = ServiceOver(used);

        for (var i = 0; i < 5; i++)
            Assert.IsType<UserCodeAlreadyUsed>(await service.VerifyAsync(SingleIssuer.Tenant, TheCode));

        // The sixth attempt meets the allowance rather than the status, so the answer changes: the
        // service does not look the code up at all once its attempts are spent.
        Assert.IsType<InvalidUserCode>(await service.VerifyAsync(SingleIssuer.Tenant, TheCode));
    }
}
