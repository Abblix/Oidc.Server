// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Collections.Generic;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.DeviceAuthorization;
using Abblix.Oidc.Server.Features.DeviceAuthorization.Interfaces;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.DeviceAuthorization;

// RFC 8628 section 6.1: the user-entered code is canonicalized before lookup.
public class UserCodeVerificationServiceTests
{
    private const string CanonicalUserCode = "WDJBMJHT";
    private const string DeviceCode = "device-code-123";
    private static readonly DeviceAuthorizationReference Reference = new("device:request:" + DeviceCode);
    private const string ClientId = "test-client";

    private static readonly DateTimeOffset Now = new(2024, 1, 1, 12, 0, 0, TimeSpan.Zero);

    private readonly CapturingLogger<UserCodeVerificationService> _logs = new();
    private readonly DeviceAuthorizationRequest _request;
    private readonly UserCodeVerificationService _service;

    public UserCodeVerificationServiceTests()
    {
        // ExpiresAt defaults to DateTimeOffset.MinValue, which is in the past: unset, verification refuses the code.
        var request = _request = new DeviceAuthorizationRequest(ClientId, [Scopes.OpenId], null, CanonicalUserCode)
        {
            ExpiresAt = Now.AddMinutes(5),
            AuthorizationDetails = new JsonArray(new JsonObject { ["type"] = "payment_initiation", ["amount"] = "200" }),
        };

        var storage = new Mock<IDeviceAuthorizationStorage>(MockBehavior.Loose);
        storage
            .Setup(s => s.TryGetByUserCodeAsync(TestTenant.Matched, It.IsAny<string>()))
            .ReturnsAsync((TenantDefinition _, string code) =>
                code == CanonicalUserCode ? (Reference, request) : null);

        var rateLimiter = new Mock<IUserCodeRateLimiter>(MockBehavior.Loose);
        rateLimiter
            .Setup(r => r.CheckAsync(TestTenant.Matched, It.IsAny<string>(), It.IsAny<string>()))
            .ReturnsAsync((UserCodeRateLimited?)null);

        var normalizer = new UserCodeNormalizer(Options.Create(new OidcOptions
        {
            DeviceAuthorization = new DeviceAuthorizationOptions
            {
                CodeLifetime = TimeSpan.FromMinutes(5),
                PollingInterval = TimeSpan.FromSeconds(5),
                DeviceCodeLength = 32,
                UserCodeLength = 8,
                VerificationUri = new Uri("https://auth.example.com/device"),
                UserCodeAlphabet = "BCDFGHJKLMNPQRSTVWXZ",
            },
        }));

        _service = new UserCodeVerificationService(
            _logs,
            storage.Object,
            rateLimiter.Object,
            normalizer,
            Mock.Of<IRequestInfoProvider>(),
            new FakeTimeProvider(new DateTimeOffset(2024, 1, 1, 12, 0, 0, TimeSpan.Zero)));
    }

    [Theory]
    [InlineData("WDJBMJHT")]
    [InlineData("wdjbmjht")]
    [InlineData("WDJB-MJHT")]
    [InlineData(" wdjb-mjht ")]
    public async Task Verify_AcceptsReadabilityVariantsOfStoredCode(string entered)
    {
        var result = await _service.VerifyAsync(SingleIssuer.Tenant, entered);

        var valid = Assert.IsType<ValidUserCode>(result);
        Assert.Equal(ClientId, valid.ClientId);
    }

    // The requested entries are the baseline the granted ones are held to at redemption, so a host gets a copy.
    [Fact]
    public async Task Verify_HandsACopyOfTheRequestedAuthorizationDetails()
    {
        var valid = Assert.IsType<ValidUserCode>(await _service.VerifyAsync(SingleIssuer.Tenant, CanonicalUserCode));

        valid.AuthorizationDetails![0]!["amount"] = "1";

        Assert.Equal("200", _request.AuthorizationDetails![0]!["amount"]!.GetValue<string>());
    }

    [Fact]
    public async Task Approve_WithoutTheRequestedAuthorizationDetails_SaysSo()
    {
        // Whether the entries reach the grant is the host's call, but a silent omission leaves a resource server
        // nothing to enforce (RFC 9396 section 9).
        var requestedDetails = new JsonArray(new JsonObject { ["type"] = "payment_initiation" });
        var service = BuildService(requestedDetails, out var logs);

        var approved = await service.ApproveAsync(SingleIssuer.Tenant, CanonicalUserCode, GrantWith(null));

        Assert.True(approved);
        var warning = Assert.Single(logs.Entries, entry => entry.Level == LogLevel.Warning);
        Assert.Contains(ClientId, warning.Message);

        // The count is part of the payload, and it is what tells the reader how much was lost.
        Assert.Contains("1", warning.Message);
        Assert.Equal(
            LogEvents.Device.UserCodeVerificationService.GrantedAuthorizationDetailsNotCarried,
            warning.EventId);
    }

    [Fact]
    public async Task Approve_WhenTheRequestCarriedNoDetails_SaysNothing()
    {
        // The silent case is the common one, so a detector that fired here would be waved away on every
        // approval and take the real finding with it.
        var service = BuildService(requestedDetails: null, out var logs);

        var approved = await service.ApproveAsync(SingleIssuer.Tenant, CanonicalUserCode, GrantWith(null));

        Assert.True(approved);
        Assert.DoesNotContain(logs.Entries, entry => entry.Level == LogLevel.Warning);
    }

    [Fact]
    public async Task Approve_WithATypeTheRequestNeverAskedFor_RefusesAndLeavesTheRequestPending()
    {
        // Narrowing is the host's to decide, widening is not: an unrequested type is refused,
        // and the request stays pending so the user can be asked again.
        var service = BuildService(
            requestedDetails: new JsonArray(new JsonObject { ["type"] = "account_information" }),
            out var logs);

        var approved = await service.ApproveAsync(
            SingleIssuer.Tenant,
            CanonicalUserCode,
            GrantWith(new JsonArray(
                new JsonObject { ["type"] = "account_information" },
                new JsonObject { ["type"] = "payment_initiation" })));

        Assert.False(approved);
        var warning = Assert.Single(logs.Entries, entry => entry.Level == LogLevel.Warning);
        Assert.Contains("payment_initiation", warning.Message);
    }

    [Fact]
    public async Task Approve_WithAnyTypeWhereTheRequestAskedForNone_RefusesAndLeavesTheRequestPending()
    {
        // A request carrying no authorization_details is judged strictly: skipping a null baseline would let a host
        // attach any authority to a device that asked for none.
        var service = BuildService(requestedDetails: null, out var logs);

        var approved = await service.ApproveAsync(
            SingleIssuer.Tenant,
            CanonicalUserCode,
            GrantWith(new JsonArray(new JsonObject { ["type"] = "admin_access" })));

        Assert.False(approved);
        var warning = Assert.Single(logs.Entries, entry => entry.Level == LogLevel.Warning);
        Assert.Contains("admin_access", warning.Message);
    }

    [Fact]
    public async Task Approve_CarryingTheAuthorizationDetails_SaysNothing()
    {
        var requestedDetails = new JsonArray(new JsonObject { ["type"] = "payment_initiation" });
        var service = BuildService(requestedDetails, out var logs);

        var approved = await service.ApproveAsync(
            SingleIssuer.Tenant,
            CanonicalUserCode,
            GrantWith((JsonArray)requestedDetails.DeepClone()));

        Assert.True(approved);
        Assert.DoesNotContain(logs.Entries, entry => entry.Level == LogLevel.Warning);
    }

    private static AuthorizedGrant GrantWith(JsonArray? authorizationDetails)
        => new(
            new AuthSession("subject", "session", Now, "pwd"),
            new AuthorizationContext(ClientId, [Scopes.OpenId], null)
            {
                AuthorizationDetails = authorizationDetails,
            });

    // The two lookups return distinct objects, as storage deserializing on every call does,
    // so deciding or writing the stale record shows.
    [Fact]
    public async Task ApproveAsync_AppliesTheDecision_ToTheRecordItReadForTheWrite()
    {
        var fromUserCode = new DeviceAuthorizationRequest(ClientId, [Scopes.OpenId], null, CanonicalUserCode)
        {
            ExpiresAt = Now.AddMinutes(5),
        };

        var fromDeviceCode = new DeviceAuthorizationRequest(ClientId, [Scopes.OpenId], null, CanonicalUserCode)
        {
            ExpiresAt = Now.AddMinutes(5),
        };

        var storage = new Mock<IDeviceAuthorizationStorage>(MockBehavior.Loose);
        storage
            .Setup(store => store.TryGetByUserCodeAsync(TestTenant.Matched, It.IsAny<string>()))
            .ReturnsAsync((TenantDefinition _, string code) => code == CanonicalUserCode ? (Reference, fromUserCode) : null);

        storage
            .Setup(store => store.TryGetAsync(TestTenant.Matched, It.IsAny<DeviceAuthorizationReference>()))
            .ReturnsAsync((TenantDefinition _, DeviceAuthorizationReference reference) => reference == Reference ? fromDeviceCode : null);

        DeviceAuthorizationRequest? written = null;
        storage
            .Setup(store => store.UpdateAsync(
                TestTenant.Matched,
                It.IsAny<DeviceAuthorizationReference>(), It.IsAny<DeviceAuthorizationRequest>(), It.IsAny<TimeSpan>()))
            .Callback<TenantDefinition, DeviceAuthorizationReference, DeviceAuthorizationRequest, TimeSpan>((_, _, r, _) => written = r)
            .Returns(Task.CompletedTask);

        var service = new UserCodeVerificationService(
            new CapturingLogger<UserCodeVerificationService>(),
            storage.Object,
            Mock.Of<IUserCodeRateLimiter>(),
            new UserCodeNormalizer(Options.Create(DeviceOptions())),
            Mock.Of<IRequestInfoProvider>(),
            new FakeTimeProvider(Now));

        Assert.True(await service.ApproveAsync(SingleIssuer.Tenant, CanonicalUserCode, GrantWith(null)));

        // The object identity is the assertion. Both records carry the same fields, so comparing values
        // would pass on either one.
        Assert.Same(fromDeviceCode, written);
        Assert.Equal(DeviceAuthorizationStatus.Authorized, fromDeviceCode.Status);

        // The approval is stamped with its moment, which a revocation at the client is measured against when the
        // device redeems it; without it the grant would be measured against the session it came from.
        Assert.Equal(Now, fromDeviceCode.AuthorizedGrant?.AuthorizedAt);

        Assert.Equal(DeviceAuthorizationStatus.Pending, fromUserCode.Status);
    }

    // Only the device request knows whether the client named a scope, so the approved grant takes its answer.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ApproveAsync_CarriesWhetherTheClientNamedAScope_OntoTheHostsGrant(bool clientNamedNoScope)
    {
        var record = new DeviceAuthorizationRequest(ClientId, [Scopes.OpenId], null, CanonicalUserCode)
        {
            ExpiresAt = Now.AddMinutes(5),
            ClientNamedNoScope = clientNamedNoScope,
        };
        var storage = new Mock<IDeviceAuthorizationStorage>(MockBehavior.Loose);
        storage
            .Setup(store => store.TryGetByUserCodeAsync(TestTenant.Matched, It.IsAny<string>()))
            .ReturnsAsync((Reference, record));
        storage
            .Setup(store => store.TryGetAsync(TestTenant.Matched, It.IsAny<DeviceAuthorizationReference>()))
            .ReturnsAsync(record);
        var service = new UserCodeVerificationService(
            new CapturingLogger<UserCodeVerificationService>(),
            storage.Object,
            Mock.Of<IUserCodeRateLimiter>(),
            new UserCodeNormalizer(Options.Create(DeviceOptions())),
            Mock.Of<IRequestInfoProvider>(),
            new FakeTimeProvider(Now));

        Assert.True(await service.ApproveAsync(SingleIssuer.Tenant, CanonicalUserCode, GrantWith(null)));

        Assert.Equal(clientNamedNoScope, record.AuthorizedGrant?.Context.ClientNamedNoScope);
    }

    // Accepting an expired code would reset its failure count, letting its holder clear the brute-force budget.
    [Fact]
    public async Task Verify_OnAPendingRecordPastItsLifetime_RefusesAndCountsAFailure()
    {
        var expired = new DeviceAuthorizationRequest(ClientId, [Scopes.OpenId], null, CanonicalUserCode)
        {
            ExpiresAt = Now.AddSeconds(-1),
        };

        var storage = new Mock<IDeviceAuthorizationStorage>(MockBehavior.Loose);
        storage
            .Setup(store => store.TryGetByUserCodeAsync(TestTenant.Matched, It.IsAny<string>()))
            .ReturnsAsync((TenantDefinition _, string code) => code == CanonicalUserCode ? (Reference, expired) : null);

        var rateLimiter = new Mock<IUserCodeRateLimiter>(MockBehavior.Loose);
        rateLimiter
            .Setup(limiter => limiter.CheckAsync(TestTenant.Matched, It.IsAny<string>(), It.IsAny<string>()))
            .ReturnsAsync((UserCodeRateLimited?)null);

        var service = new UserCodeVerificationService(
            new CapturingLogger<UserCodeVerificationService>(),
            storage.Object,
            rateLimiter.Object,
            new UserCodeNormalizer(Options.Create(DeviceOptions())),
            Mock.Of<IRequestInfoProvider>(),
            new FakeTimeProvider(Now));

        var result = await service.VerifyAsync(SingleIssuer.Tenant, CanonicalUserCode);

        Assert.IsType<InvalidUserCode>(result);

        // Both halves, because a refusal that still reset the counter would satisfy the line above.
        rateLimiter.Verify(
            limiter => limiter.RecordFailureAsync(TestTenant.Matched, CanonicalUserCode, It.IsAny<string>()), Times.Once);
        rateLimiter.Verify(
            limiter => limiter.RecordSuccessAsync(It.IsAny<TenantDefinition>(), It.IsAny<string>(), It.IsAny<string>()), Times.Never);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ADecisionOnARecordAtItsExpiry_IsRefused(bool approving)
    {
        var expired = new DeviceAuthorizationRequest(ClientId, [Scopes.OpenId], null, CanonicalUserCode)
        {
            ExpiresAt = Now,
        };

        var storage = new Mock<IDeviceAuthorizationStorage>(MockBehavior.Loose);
        storage
            .Setup(store => store.TryGetByUserCodeAsync(TestTenant.Matched, It.IsAny<string>()))
            .ReturnsAsync((TenantDefinition _, string code) => code == CanonicalUserCode ? (Reference, expired) : null);
        storage
            .Setup(store => store.TryGetAsync(TestTenant.Matched, It.IsAny<DeviceAuthorizationReference>()))
            .ReturnsAsync((TenantDefinition _, DeviceAuthorizationReference reference) => reference == Reference ? expired : null);

        var service = new UserCodeVerificationService(
            new CapturingLogger<UserCodeVerificationService>(),
            storage.Object,
            Mock.Of<IUserCodeRateLimiter>(),
            new UserCodeNormalizer(Options.Create(DeviceOptions())),
            Mock.Of<IRequestInfoProvider>(),
            new FakeTimeProvider(Now));

        var decided = approving
            ? await service.ApproveAsync(SingleIssuer.Tenant, CanonicalUserCode, GrantWith(null))
            : await service.DenyAsync(SingleIssuer.Tenant, CanonicalUserCode);

        Assert.False(decided);

        // The record is untouched, which is the half a bare false does not say: a decision written with
        // a non-positive cache TTL is what refusing here avoids.
        Assert.Equal(DeviceAuthorizationStatus.Pending, expired.Status);
        storage.Verify(
            store => store.UpdateAsync(
                It.IsAny<TenantDefinition>(),
                It.IsAny<DeviceAuthorizationReference>(), It.IsAny<DeviceAuthorizationRequest>(), It.IsAny<TimeSpan>()),
            Times.Never);
    }

    private static UserCodeVerificationService BuildService(
        JsonArray? requestedDetails,
        out CapturingLogger<UserCodeVerificationService> logs)
    {
        var request = new DeviceAuthorizationRequest(ClientId, [Scopes.OpenId], null, CanonicalUserCode)
        {
            AuthorizationDetails = requestedDetails,
            ExpiresAt = Now.AddMinutes(5),
        };

        var storage = new Mock<IDeviceAuthorizationStorage>(MockBehavior.Loose);
        storage
            .Setup(store => store.TryGetByUserCodeAsync(TestTenant.Matched, It.IsAny<string>()))
            .ReturnsAsync((TenantDefinition _, string code) => code == CanonicalUserCode ? (Reference, request) : null);

        // The decision is applied to the record re-read at the write, so a fixture answering only the user-code
        // lookup would describe a record consumed in between.
        storage
            .Setup(store => store.TryGetAsync(TestTenant.Matched, It.IsAny<DeviceAuthorizationReference>()))
            .ReturnsAsync((TenantDefinition _, DeviceAuthorizationReference reference) => reference == Reference ? request : null);

        logs = new CapturingLogger<UserCodeVerificationService>();
        return new UserCodeVerificationService(
            logs,
            storage.Object,
            Mock.Of<IUserCodeRateLimiter>(),
            new UserCodeNormalizer(Options.Create(DeviceOptions())),
            Mock.Of<IRequestInfoProvider>(),
            new FakeTimeProvider(Now));
    }

    // Writing back a consumed record would let a second token set be issued,
    // and writing over another decision would reverse it.
    [Theory]
    [InlineData(true, null)]
    [InlineData(false, null)]
    [InlineData(true, DeviceAuthorizationStatus.Denied)]
    [InlineData(true, DeviceAuthorizationStatus.Authorized)]
    [InlineData(false, DeviceAuthorizationStatus.Authorized)]
    [InlineData(false, DeviceAuthorizationStatus.Denied)]
    public async Task ADecisionOnARecordNoLongerPending_IsNotWrittenBack(
        bool approving, DeviceAuthorizationStatus? advancedTo)
    {
        var request = new DeviceAuthorizationRequest(ClientId, [Scopes.OpenId], null, CanonicalUserCode)
        {
            ExpiresAt = Now.AddMinutes(5),
        };

        // What the re-read finds. Null is the record consumed and gone; a status is another decision
        // having landed first, on a record that is still there.
        var current = advancedTo is null
            ? null
            : new DeviceAuthorizationRequest(ClientId, [Scopes.OpenId], null, CanonicalUserCode)
            {
                ExpiresAt = Now.AddMinutes(5),
                Status = advancedTo.Value,
            };

        var storage = new Mock<IDeviceAuthorizationStorage>(MockBehavior.Loose);
        storage
            .Setup(store => store.TryGetByUserCodeAsync(TestTenant.Matched, It.IsAny<string>()))
            .ReturnsAsync((TenantDefinition _, string code) => code == CanonicalUserCode ? (Reference, request) : null);

        storage
            .Setup(store => store.TryGetAsync(TestTenant.Matched, It.IsAny<DeviceAuthorizationReference>()))
            .ReturnsAsync(current);

        var service = new UserCodeVerificationService(
            new CapturingLogger<UserCodeVerificationService>(),
            storage.Object,
            Mock.Of<IUserCodeRateLimiter>(),
            new UserCodeNormalizer(Options.Create(DeviceOptions())),
            Mock.Of<IRequestInfoProvider>(),
            new FakeTimeProvider(Now));

        var decided = approving
            ? await service.ApproveAsync(SingleIssuer.Tenant, CanonicalUserCode, GrantWith(null))
            : await service.DenyAsync(SingleIssuer.Tenant, CanonicalUserCode);

        Assert.False(decided);
        storage.Verify(
            store => store.UpdateAsync(It.IsAny<TenantDefinition>(), It.IsAny<DeviceAuthorizationReference>(), It.IsAny<DeviceAuthorizationRequest>(), It.IsAny<TimeSpan>()),
            Times.Never);
    }

    private static OidcOptions DeviceOptions() => new()
    {
        DeviceAuthorization = new DeviceAuthorizationOptions
        {
            CodeLifetime = TimeSpan.FromMinutes(5),
            PollingInterval = TimeSpan.FromSeconds(5),
            DeviceCodeLength = 32,
            UserCodeLength = 8,
            VerificationUri = new Uri("https://auth.example.com/device"),
            UserCodeAlphabet = "BCDFGHJKLMNPQRSTVWXZ",
        },
    };

    private sealed class CapturingLogger<T> : ILogger<T>
    {
        private readonly List<(LogLevel Level, int EventId, string Message)> _entries = [];

        // The event id is kept because runbooks key off the number, so a test that ignored it would let
        // the number change without noticing.
        public IReadOnlyList<(LogLevel Level, int EventId, string Message)> Entries => _entries;

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter)
            => _entries.Add((logLevel, eventId.Id, formatter(state, exception)));
    }
}
