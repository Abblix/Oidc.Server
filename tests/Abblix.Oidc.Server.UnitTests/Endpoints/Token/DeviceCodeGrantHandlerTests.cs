// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Token.Grants;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.DeviceAuthorization;
using Abblix.Oidc.Server.Features.DeviceAuthorization.Interfaces;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.RandomGenerators;
using Abblix.Oidc.Server.Features.Storages;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Implementation;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Moq;
using Xunit;
using StoredDeviceAuthorizationRequest = Abblix.Oidc.Server.Features.DeviceAuthorization.DeviceAuthorizationRequest;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Token;

public class DeviceCodeGrantHandlerTests
{
    private const string ClientId = "device_client_123";
    private const string DeviceCode = "device_code_abc123";
    private const string UserCode = "12345678";
    private const string UserId = "user_456";

    private readonly Mock<IDeviceAuthorizationStorage> _storage;
    private readonly DeviceCodeGrantHandler _handler;
    private readonly IPollScheduleStore _pollSchedule;
    private readonly DateTimeOffset _currentTime = new(2024, 1, 1, 12, 0, 0, TimeSpan.Zero);
    private readonly TimeSpan _pollingInterval = TimeSpan.FromSeconds(5);

    public DeviceCodeGrantHandlerTests()
    {
        _storage = new Mock<IDeviceAuthorizationStorage>(MockBehavior.Strict);
        var timeProvider = new FakeTimeProvider(_currentTime);

        var options = Options.Create(new OidcOptions
        {
            DeviceAuthorization = new DeviceAuthorizationOptions
            {
                CodeLifetime = TimeSpan.FromMinutes(15),
                PollingInterval = _pollingInterval,
                DeviceCodeLength = 32,
                UserCodeLength = 8,
                VerificationUri = new Uri("https://example.com/device")
            }
        });

        _pollSchedule = NewPollSchedule();

        _handler = new DeviceCodeGrantHandler(
            NullLogger<DeviceCodeGrantHandler>.Instance,
            _storage.Object,
            _pollSchedule,
            new EntityStorageKeyFactory(),
            StubAuthorizationDetailsPolicy.Accepting,
            timeProvider,
            options);
    }

    // RFC 6749 section 5.2: a token request without the required device_code parameter is invalid_request.
    [Fact]
    public async Task AuthorizeAsync_MissingDeviceCode_ReturnsInvalidRequest()
    {
        var result = await _handler.AuthorizeAsync(SingleIssuer.Tenant, new TokenRequest(), new ClientInfo(ClientId), Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
    }

    [Fact]
    public void GrantTypesSupported_ShouldContainDeviceCode()
    {
        var supportedGrantTypes = _handler.GrantTypesSupported;

        Assert.Contains(GrantTypes.DeviceAuthorization, supportedGrantTypes);
    }

    [Fact]
    public async Task AuthorizedRequest_ShouldReturnGrantThatRemovesItFromStorageWhenSpent()
    {
        var clientInfo = new ClientInfo(ClientId);
        var tokenRequest = new TokenRequest { DeviceCode = DeviceCode };

        var expectedGrant = new AuthorizedGrant(
            new AuthSession(UserId, "session_123", _currentTime, "device"),
            new AuthorizationContext(ClientId, [Scopes.OpenId], null));

        var deviceRequest = new StoredDeviceAuthorizationRequest(ClientId, [Scopes.OpenId], null, UserCode)
        {
            Status = DeviceAuthorizationStatus.Authorized,
            AuthorizedGrant = expectedGrant,
            ExpiresAt = _currentTime.AddMinutes(15)
        };

        _storage.Setup(s => s.TryGetByDeviceCodeAsync(TestTenant.Matched, DeviceCode)).ReturnsAsync(deviceRequest);
        _storage.Setup(s => s.TryRemoveAsync(TestTenant.Matched, DeviceCode, UserCode)).ReturnsAsync(true);

        var result = await _handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.NotNull(grant);
        Assert.Equal(UserId, grant.AuthSession.Subject);
        Assert.Equal(ClientId, grant.Context.ClientId);
        _storage.Verify(s => s.TryRemoveAsync(TestTenant.Matched, DeviceCode, UserCode), Times.Never);

        Assert.NotNull(grant.Redemption);
        Assert.Null(await grant.Redemption.SpendAsync(SingleIssuer.Tenant, clientInfo));
        _storage.Verify(s => s.TryRemoveAsync(TestTenant.Matched, DeviceCode, UserCode), Times.Once);
    }

    // The redemption judges the grant again: a host writes storage through the public seam and can replace the
    // grant after approving it.
    [Fact]
    public async Task AuthorizedGrantWideningTheRequest_IsRefusedWhenTheCodeIsRedeemed()
    {
        var clientInfo = new ClientInfo(ClientId);
        var tokenRequest = new TokenRequest { DeviceCode = DeviceCode };

        var deviceRequest = new StoredDeviceAuthorizationRequest(ClientId, [Scopes.OpenId], null, UserCode)
        {
            Status = DeviceAuthorizationStatus.Authorized,
            AuthorizedGrant = GrantWith(new JsonArray(new JsonObject { ["type"] = "admin_access" })),
            AuthorizationDetails = new JsonArray(new JsonObject { ["type"] = "payment_initiation" }),
            ExpiresAt = _currentTime.AddMinutes(15),
        };

        _storage.Setup(storage => storage.TryGetByDeviceCodeAsync(TestTenant.Matched, DeviceCode)).ReturnsAsync(deviceRequest);
        _storage.Setup(storage => storage.RemoveAsync(TestTenant.Matched, DeviceCode)).Returns(Task.CompletedTask);

        var result = await _handler.AuthorizeAsync(
            SingleIssuer.Tenant,
            tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.AccessDenied, error.Error);

        // RFC 8628 section 3.5: any code but authorization_pending or slow_down ends polling, so the record is
        // removed as on a user denial.
        _storage.Verify(storage => storage.RemoveAsync(TestTenant.Matched, DeviceCode), Times.Once);
    }

    // Control: a handler refusing every request carrying authorization_details would pass the widening case.
    [Fact]
    public async Task AuthorizedGrantInsideTheRequest_IsRedeemed()
    {
        var clientInfo = new ClientInfo(ClientId);
        var tokenRequest = new TokenRequest { DeviceCode = DeviceCode };

        var deviceRequest = new StoredDeviceAuthorizationRequest(ClientId, [Scopes.OpenId], null, UserCode)
        {
            Status = DeviceAuthorizationStatus.Authorized,
            AuthorizedGrant = GrantWith(new JsonArray(new JsonObject { ["type"] = "payment_initiation" })),
            AuthorizationDetails = new JsonArray(
                new JsonObject { ["type"] = "payment_initiation" },
                new JsonObject { ["type"] = "account_information" }),
            ExpiresAt = _currentTime.AddMinutes(15),
        };

        _storage.Setup(storage => storage.TryGetByDeviceCodeAsync(TestTenant.Matched, DeviceCode)).ReturnsAsync(deviceRequest);
        _storage.Setup(storage => storage.TryRemoveAsync(TestTenant.Matched, DeviceCode, UserCode)).ReturnsAsync(true);

        var result = await _handler.AuthorizeAsync(
            SingleIssuer.Tenant,
            tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.Equal(UserId, grant.AuthSession.Subject);
    }

    // A null baseline is judged strictly, as nothing asked for. CIBA reads null the opposite way on purpose: its
    // stored member postdates that flow, while the device record has carried it from the start.
    [Fact]
    public async Task AuthorizedGrantWhereTheRequestAskedForNone_IsRefusedWhenTheCodeIsRedeemed()
    {
        var clientInfo = new ClientInfo(ClientId);
        var tokenRequest = new TokenRequest { DeviceCode = DeviceCode };

        var deviceRequest = new StoredDeviceAuthorizationRequest(ClientId, [Scopes.OpenId], null, UserCode)
        {
            Status = DeviceAuthorizationStatus.Authorized,
            AuthorizedGrant = GrantWith(new JsonArray(new JsonObject { ["type"] = "admin_access" })),
            AuthorizationDetails = null,
            ExpiresAt = _currentTime.AddMinutes(15),
        };

        _storage.Setup(storage => storage.TryGetByDeviceCodeAsync(TestTenant.Matched, DeviceCode)).ReturnsAsync(deviceRequest);
        _storage.Setup(storage => storage.RemoveAsync(TestTenant.Matched, DeviceCode)).Returns(Task.CompletedTask);

        var result = await _handler.AuthorizeAsync(
            SingleIssuer.Tenant,
            tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.AccessDenied, error.Error);
    }

    // An entry that is not an object is dropped by conversion, so only the count of entries refuses that grant.
    // The request asks for a type, so this is not the escaped-type refusal.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AuthorizedGrantTheComparisonCannotRead_IsRefusedWhenTheCodeIsRedeemed(bool notAnObject)
    {
        var clientInfo = new ClientInfo(ClientId);
        var tokenRequest = new TokenRequest { DeviceCode = DeviceCode };

        var unreadable = notAnObject
            ? new JsonArray(JsonValue.Create("payment_initiation"))
            : new JsonArray(new JsonObject { ["actions"] = new JsonArray(JsonValue.Create("initiate")) });

        var deviceRequest = new StoredDeviceAuthorizationRequest(ClientId, [Scopes.OpenId], null, UserCode)
        {
            Status = DeviceAuthorizationStatus.Authorized,
            AuthorizedGrant = GrantWith(unreadable),
            AuthorizationDetails = new JsonArray(new JsonObject { ["type"] = "payment_initiation" }),
            ExpiresAt = _currentTime.AddMinutes(15),
        };

        _storage.Setup(storage => storage.TryGetByDeviceCodeAsync(TestTenant.Matched, DeviceCode)).ReturnsAsync(deviceRequest);
        _storage.Setup(storage => storage.RemoveAsync(TestTenant.Matched, DeviceCode)).Returns(Task.CompletedTask);

        var result = await _handler.AuthorizeAsync(
            SingleIssuer.Tenant,
            tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.AccessDenied, error.Error);
    }

    // The type comparison passes a requested type, so only the per-type validator sees raised content (RFC 9396
    // section 6.1).
    [Fact]
    public async Task AuthorizedGrantTheValidatorRefuses_IsNotRedeemed()
    {
        var policy = StubAuthorizationDetailsPolicy.Refusing("instructedAmount exceeds what was requested");
        var handler = HandlerWith(policy);

        var deviceRequest = new StoredDeviceAuthorizationRequest(ClientId, [Scopes.OpenId], null, UserCode)
        {
            Status = DeviceAuthorizationStatus.Authorized,
            AuthorizedGrant = GrantWith(new JsonArray(new JsonObject { ["type"] = "payment_initiation" })),
            AuthorizationDetails = new JsonArray(new JsonObject { ["type"] = "payment_initiation" }),
            ExpiresAt = _currentTime.AddMinutes(15),
        };

        _storage.Setup(storage => storage.TryGetByDeviceCodeAsync(TestTenant.Matched, DeviceCode)).ReturnsAsync(deviceRequest);
        _storage.Setup(storage => storage.RemoveAsync(TestTenant.Matched, DeviceCode)).Returns(Task.CompletedTask);

        var result = await handler.AuthorizeAsync(
            SingleIssuer.Tenant,
            new TokenRequest { DeviceCode = DeviceCode }, new ClientInfo(ClientId),
            Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));

        // RFC 9396 section 14.6 registers this with the token endpoint among its usage locations and
        // refers to section 5: details not conforming to their type definition must be refused.
        Assert.Equal(ErrorCodes.InvalidAuthorizationDetails, error.Error);

        // The validator's words may name a tenant or a configuration key, so they go to the log and a fixed string
        // goes on the wire.
        Assert.DoesNotContain("instructedAmount", error.ErrorDescription, StringComparison.Ordinal);
        _storage.Verify(storage => storage.RemoveAsync(TestTenant.Matched, DeviceCode), Times.Once);
    }

    // The end user approved the grant out of band, so a validator's edits must not reach it. Asserted on what
    // it saw: an unchanged grant also holds over a handler that never asked.
    [Fact]
    public async Task TheValidatorIsAskedOnACopy_NotOnTheGrant()
    {
        var policy = StubAuthorizationDetailsPolicy.Accepting;
        var handler = HandlerWith(policy);

        var granted = new JsonArray(new JsonObject { ["type"] = "payment_initiation" });
        var deviceRequest = new StoredDeviceAuthorizationRequest(ClientId, [Scopes.OpenId], null, UserCode)
        {
            Status = DeviceAuthorizationStatus.Authorized,
            AuthorizedGrant = GrantWith(granted),
            AuthorizationDetails = new JsonArray(new JsonObject { ["type"] = "payment_initiation" }),
            ExpiresAt = _currentTime.AddMinutes(15),
        };

        _storage.Setup(storage => storage.TryGetByDeviceCodeAsync(TestTenant.Matched, DeviceCode)).ReturnsAsync(deviceRequest);
        _storage.Setup(storage => storage.TryRemoveAsync(TestTenant.Matched, DeviceCode, UserCode)).ReturnsAsync(true);

        var result = await handler.AuthorizeAsync(
            SingleIssuer.Tenant,
            new TokenRequest { DeviceCode = DeviceCode }, new ClientInfo(ClientId),
            Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out _));
        Assert.Equal(1, policy.GrantedCalls);
        Assert.Same(deviceRequest.AuthorizationDetails, policy.LastRequested);
        Assert.NotNull(policy.LastSeen);
        Assert.NotSame(granted, policy.LastSeen);
        Assert.Equal(granted.ToJsonString(), policy.LastSeen.ToJsonString());
    }

    // The device code is claimed only once tokens are issued, so giving up spends nothing.
    [Fact]
    public async Task AnAbandonedPoll_GivesUpWithoutClaimingTheCode()
    {
        var policy = StubAuthorizationDetailsPolicy.HonouringCancellation;
        var handler = HandlerWith(policy);

        var deviceRequest = new StoredDeviceAuthorizationRequest(ClientId, [Scopes.OpenId], null, UserCode)
        {
            Status = DeviceAuthorizationStatus.Authorized,
            AuthorizedGrant = GrantWith(new JsonArray(new JsonObject { ["type"] = "payment_initiation" })),
            AuthorizationDetails = new JsonArray(new JsonObject { ["type"] = "payment_initiation" }),
            ExpiresAt = _currentTime.AddMinutes(15),
        };

        _storage.Setup(storage => storage.TryGetByDeviceCodeAsync(TestTenant.Matched, DeviceCode)).ReturnsAsync(deviceRequest);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => handler.AuthorizeAsync(
            SingleIssuer.Tenant,
            new TokenRequest { DeviceCode = DeviceCode }, new ClientInfo(ClientId),
            Mock.Of<IClientInfoProvider>(), new CancellationToken(canceled: true)));

        Assert.Equal(1, policy.GrantedCalls);
        _storage.Verify(storage => storage.TryRemoveAsync(TestTenant.Matched, DeviceCode, UserCode), Times.Never);
    }

    // Over a real memory cache, so the next read sees what the handler wrote.
    private static IPollScheduleStore NewPollSchedule()
        => new PollScheduleStore(
            new DistributedCacheStorage(
                new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions())),
                new ProtobufSerializer()));

    private DeviceCodeGrantHandler HandlerWith(StubAuthorizationDetailsPolicy policy)
        => new(
            NullLogger<DeviceCodeGrantHandler>.Instance,
            _storage.Object,
            NewPollSchedule(),
            new EntityStorageKeyFactory(),
            policy,
            new FakeTimeProvider(_currentTime),
            Options.Create(new OidcOptions
            {
                DeviceAuthorization = new DeviceAuthorizationOptions
                {
                    CodeLifetime = TimeSpan.FromMinutes(15),
                    PollingInterval = _pollingInterval,
                    DeviceCodeLength = 32,
                    UserCodeLength = 8,
                    VerificationUri = new Uri("https://example.com/device"),
                },
            }));

    private AuthorizedGrant GrantWith(JsonArray authorizationDetails)
        => new(
            new AuthSession(UserId, "session_123", _currentTime, "device"),
            new AuthorizationContext(ClientId, [Scopes.OpenId], null)
            {
                AuthorizationDetails = authorizationDetails,
            });

    // RFC 8628 section 3.5: a lost claim answers expired_token, so one device code never yields two token sets.
    [Fact]
    public async Task AuthorizedRequest_RaceCondition_ShouldReturnExpiredTokenError()
    {
        var clientInfo = new ClientInfo(ClientId);
        var tokenRequest = new TokenRequest { DeviceCode = DeviceCode };

        var expectedGrant = new AuthorizedGrant(
            new AuthSession(UserId, "session_123", _currentTime, "device"),
            new AuthorizationContext(ClientId, [Scopes.OpenId], null));

        var deviceRequest = new StoredDeviceAuthorizationRequest(ClientId, [Scopes.OpenId], null, UserCode)
        {
            Status = DeviceAuthorizationStatus.Authorized,
            AuthorizedGrant = expectedGrant,
            ExpiresAt = _currentTime.AddMinutes(15)
        };

        _storage.Setup(s => s.TryGetByDeviceCodeAsync(TestTenant.Matched, DeviceCode)).ReturnsAsync(deviceRequest);
        _storage.Setup(s => s.TryRemoveAsync(TestTenant.Matched, DeviceCode, UserCode)).ReturnsAsync(false);

        var result = await _handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);
        Assert.True(result.TryGetSuccess(out var grant));
        var error = await grant.Redemption!.SpendAsync(SingleIssuer.Tenant, clientInfo);

        Assert.NotNull(error);
        Assert.Equal(ErrorCodes.ExpiredToken, error.Error);
        Assert.Contains("already used", error.ErrorDescription, StringComparison.OrdinalIgnoreCase);

        _storage.Verify(s => s.TryRemoveAsync(TestTenant.Matched, DeviceCode, UserCode), Times.Once);
    }

    // RFC 6749 section 5.2: a code not held and carrying no expiry is invalid_grant.
    [Fact]
    public async Task DeviceCodeNotFound_ShouldReturnInvalidGrantError()
    {
        var clientInfo = new ClientInfo(ClientId);
        var tokenRequest = new TokenRequest { DeviceCode = DeviceCode };

        _storage.Setup(s => s.TryGetByDeviceCodeAsync(TestTenant.Matched, DeviceCode)).ReturnsAsync((StoredDeviceAuthorizationRequest?)null);

        var result = await _handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidGrant, error.Error);
    }

    // The id's own instant decides: expired_token once it has come, as while the record is held.
    [Theory]
    [InlineData(-1, ErrorCodes.ExpiredToken)]
    [InlineData(0, ErrorCodes.ExpiredToken)]
    [InlineData(1, ErrorCodes.InvalidGrant)]
    public async Task DeviceCodeNotFound_IsAnsweredByTheExpiryItCarries(int secondsLeft, string expectedError)
    {
        var deviceCode = ExpiringIdentifier.Compose(DeviceCode, _currentTime.AddSeconds(secondsLeft));
        _storage.Setup(s => s.TryGetByDeviceCodeAsync(TestTenant.Matched, deviceCode)).ReturnsAsync((StoredDeviceAuthorizationRequest?)null);

        var result = await _handler.AuthorizeAsync(
            SingleIssuer.Tenant,
            new TokenRequest { DeviceCode = deviceCode },
            new ClientInfo(ClientId),
            Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(expectedError, error.Error);
    }

    // At the exact expiry instant the endpoint and HasLifetimeLeft, which approval and denial ask, must agree.
    [Fact]
    public async Task PolledAtExactlyItsExpiry_TheCodeIsExpiredAndSoSaysTheRecord()
    {
        var clientInfo = new ClientInfo(ClientId);
        var tokenRequest = new TokenRequest { DeviceCode = DeviceCode };

        var deviceRequest = new StoredDeviceAuthorizationRequest(ClientId, [Scopes.OpenId], null, UserCode)
        {
            Status = DeviceAuthorizationStatus.Pending,
            ExpiresAt = _currentTime,
        };

        // The other half of the property, on the same instant: whatever the endpoint answers, the record
        // must answer the same, and a row asserting only the endpoint would let the two drift apart.
        Assert.False(deviceRequest.HasLifetimeLeft(_currentTime, out _));

        _storage.Setup(s => s.TryGetByDeviceCodeAsync(TestTenant.Matched, DeviceCode)).ReturnsAsync(deviceRequest);
        _storage.Setup(s => s.RemoveAsync(TestTenant.Matched, DeviceCode)).Returns(Task.CompletedTask);

        var result = await _handler.AuthorizeAsync(
            SingleIssuer.Tenant,
            tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.ExpiredToken, error.Error);

        // The code is taken out of storage rather than left for the next poll to refuse again.
        _storage.Verify(s => s.RemoveAsync(TestTenant.Matched, DeviceCode), Times.Once);
    }

    // One tick before expiry catches a boundary shifted early, which cases minutes away from it cannot.
    [Fact]
    public async Task PolledOneTickBeforeItsExpiry_TheCodeIsStillPending()
    {
        var clientInfo = new ClientInfo(ClientId);
        var tokenRequest = new TokenRequest { DeviceCode = DeviceCode };

        var deviceRequest = new StoredDeviceAuthorizationRequest(ClientId, [Scopes.OpenId], null, UserCode)
        {
            Status = DeviceAuthorizationStatus.Pending,
            ExpiresAt = _currentTime.AddTicks(1),
        };

        Assert.True(deviceRequest.HasLifetimeLeft(_currentTime, out _));

        _storage.Setup(s => s.TryGetByDeviceCodeAsync(TestTenant.Matched, DeviceCode)).ReturnsAsync(deviceRequest);
        _storage
            .Setup(s => s.UpdateAsync(
                TestTenant.Matched,
                It.IsAny<Abblix.Oidc.Server.Features.DeviceAuthorization.DeviceAuthorizationReference>(),
                It.IsAny<Abblix.Oidc.Server.Features.DeviceAuthorization.DeviceAuthorizationRequest>(),
                It.IsAny<TimeSpan>()))
            .Returns(Task.CompletedTask);

        var result = await _handler.AuthorizeAsync(
            SingleIssuer.Tenant,
            tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.AuthorizationPending, error.Error);
    }

    [Fact]
    public async Task WrongClient_ShouldReturnInvalidGrantError()
    {
        var wrongClientInfo = new ClientInfo("different_client_456");
        var tokenRequest = new TokenRequest { DeviceCode = DeviceCode };

        var deviceRequest = new StoredDeviceAuthorizationRequest(ClientId, [Scopes.OpenId], null, UserCode)
        {
            Status = DeviceAuthorizationStatus.Pending,
            ExpiresAt = _currentTime.AddMinutes(15)
        };

        _storage.Setup(s => s.TryGetByDeviceCodeAsync(TestTenant.Matched, DeviceCode)).ReturnsAsync(deviceRequest);

        var result = await _handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, wrongClientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidGrant, error.Error);
        Assert.Contains("issued to another client", error.ErrorDescription, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task PendingRequest_PolledTooEarly_ShouldReturnSlowDownErrorAndIncreaseInterval()
    {
        var clientInfo = new ClientInfo(ClientId);
        var tokenRequest = new TokenRequest { DeviceCode = DeviceCode };

        var nextPollAt = _currentTime.AddSeconds(5);

        var deviceRequest = new StoredDeviceAuthorizationRequest(ClientId, [Scopes.OpenId], null, UserCode)
        {
            Status = DeviceAuthorizationStatus.Pending,
            ExpiresAt = _currentTime.AddMinutes(15)
        };

        _storage.Setup(s => s.TryGetByDeviceCodeAsync(TestTenant.Matched, DeviceCode)).ReturnsAsync(deviceRequest);

        var pollKey = new EntityStorageKeyFactory().DeviceAuthorizationNextPollKey(SingleIssuer.Tenant, DeviceCode);
        await _pollSchedule.SetNextPollAtAsync(pollKey, nextPollAt, TimeSpan.FromMinutes(15));

        var result = await _handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.SlowDown, error.Error);

        // Pushed further out rather than reset from now, so ignoring the interval buys nothing.
        Assert.Equal(nextPollAt + _pollingInterval, await _pollSchedule.TryGetNextPollAtAsync(pollKey));

        // And the request itself is untouched, which is what keeps a poll from overwriting an approval.
        _storage.Verify(
            s => s.UpdateAsync(It.IsAny<TenantDefinition>(), It.IsAny<Abblix.Oidc.Server.Features.DeviceAuthorization.DeviceAuthorizationReference>(), It.IsAny<StoredDeviceAuthorizationRequest>(), It.IsAny<TimeSpan>()),
            Times.Never);
    }

    [Fact]
    public async Task PendingRequest_NormalPoll_ShouldReturnAuthorizationPendingErrorAndNoteTheNextPoll()
    {
        var clientInfo = new ClientInfo(ClientId);
        var tokenRequest = new TokenRequest { DeviceCode = DeviceCode };

        var deviceRequest = new StoredDeviceAuthorizationRequest(ClientId, [Scopes.OpenId], null, UserCode)
        {
            Status = DeviceAuthorizationStatus.Pending,
            ExpiresAt = _currentTime.AddMinutes(15)
        };

        _storage.Setup(s => s.TryGetByDeviceCodeAsync(TestTenant.Matched, DeviceCode)).ReturnsAsync(deviceRequest);

        var result = await _handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.AuthorizationPending, error.Error);
        Assert.Contains("pending", error.ErrorDescription, StringComparison.OrdinalIgnoreCase);

        var pollKey = new EntityStorageKeyFactory().DeviceAuthorizationNextPollKey(SingleIssuer.Tenant, DeviceCode);
        Assert.Equal(_currentTime + _pollingInterval, await _pollSchedule.TryGetNextPollAtAsync(pollKey));

        // And the request itself is untouched, which is what keeps a poll from overwriting an approval.
        _storage.Verify(
            s => s.UpdateAsync(It.IsAny<TenantDefinition>(), It.IsAny<Abblix.Oidc.Server.Features.DeviceAuthorization.DeviceAuthorizationReference>(), It.IsAny<StoredDeviceAuthorizationRequest>(), It.IsAny<TimeSpan>()),
            Times.Never);
    }

    [Fact]
    public async Task DeniedRequest_ShouldReturnAccessDeniedErrorAndRemoveFromStorage()
    {
        var clientInfo = new ClientInfo(ClientId);
        var tokenRequest = new TokenRequest { DeviceCode = DeviceCode };

        var deviceRequest = new StoredDeviceAuthorizationRequest(ClientId, [Scopes.OpenId], null, UserCode)
        {
            Status = DeviceAuthorizationStatus.Denied,
            ExpiresAt = _currentTime.AddMinutes(15)
        };

        _storage.Setup(s => s.TryGetByDeviceCodeAsync(TestTenant.Matched, DeviceCode)).ReturnsAsync(deviceRequest);
        _storage.Setup(s => s.RemoveAsync(TestTenant.Matched, DeviceCode)).Returns(Task.CompletedTask);

        var result = await _handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.AccessDenied, error.Error);
        Assert.Contains("denied", error.ErrorDescription, StringComparison.OrdinalIgnoreCase);

        _storage.Verify(s => s.RemoveAsync(TestTenant.Matched, DeviceCode), Times.Once);
    }

    [Fact]
    public async Task MissingDeviceCode_ShouldCallParameterValidator()
    {
        var clientInfo = new ClientInfo(ClientId);
        var tokenRequest = new TokenRequest { DeviceCode = null };

        _storage.Setup(s => s.TryGetByDeviceCodeAsync(TestTenant.Matched, null!)).ReturnsAsync((StoredDeviceAuthorizationRequest?)null);

        var result = await _handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out _));
    }

    [Fact]
    public async Task PendingRequest_ShouldNotRemoveFromStorage()
    {
        var clientInfo = new ClientInfo(ClientId);
        var tokenRequest = new TokenRequest { DeviceCode = DeviceCode };

        var deviceRequest = new StoredDeviceAuthorizationRequest(ClientId, [Scopes.OpenId], null, UserCode)
        {
            Status = DeviceAuthorizationStatus.Pending,
            ExpiresAt = _currentTime.AddMinutes(15)
        };

        _storage.Setup(s => s.TryGetByDeviceCodeAsync(TestTenant.Matched, DeviceCode)).ReturnsAsync(deviceRequest);
        _storage.Setup(s => s.UpdateAsync(TestTenant.Matched, It.IsAny<Abblix.Oidc.Server.Features.DeviceAuthorization.DeviceAuthorizationReference>(), deviceRequest, It.IsAny<TimeSpan>())).Returns(Task.CompletedTask);

        await _handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        _storage.Verify(s => s.RemoveAsync(It.IsAny<TenantDefinition>(), It.IsAny<string>()), Times.Never);
    }

    [Fact]
    public async Task AuthorizedRequest_ShouldPreserveGrantInformation()
    {
        var clientInfo = new ClientInfo(ClientId);
        var tokenRequest = new TokenRequest { DeviceCode = DeviceCode };

        var sessionId = "session_xyz";
        var authTime = _currentTime.AddMinutes(-5);
        var scope = new[] { Scopes.OpenId, Scopes.Profile };

        var expectedGrant = new AuthorizedGrant(
            new AuthSession(UserId, sessionId, authTime, "device"),
            new AuthorizationContext(ClientId, scope, null));

        var deviceRequest = new StoredDeviceAuthorizationRequest(ClientId, scope, null, UserCode)
        {
            Status = DeviceAuthorizationStatus.Authorized,
            AuthorizedGrant = expectedGrant,
            ExpiresAt = _currentTime.AddMinutes(15)
        };

        _storage.Setup(s => s.TryGetByDeviceCodeAsync(TestTenant.Matched, DeviceCode)).ReturnsAsync(deviceRequest);
        _storage.Setup(s => s.TryRemoveAsync(TestTenant.Matched, DeviceCode, UserCode)).ReturnsAsync(true);

        var result = await _handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.Equal(UserId, grant.AuthSession.Subject);
        Assert.Equal(sessionId, grant.AuthSession.SessionId);
        Assert.Equal(authTime, grant.AuthSession.AuthenticationTime);
        Assert.Equal("device", grant.AuthSession.IdentityProvider);
        Assert.Equal(ClientId, grant.Context.ClientId);
        Assert.Equal(scope, grant.Context.Scope);
    }

    [Fact]
    public async Task PendingRequest_ExactlyAtTheInstantGiven_ShouldReturnAuthorizationPending()
    {
        var clientInfo = new ClientInfo(ClientId);
        var tokenRequest = new TokenRequest { DeviceCode = DeviceCode };

        var deviceRequest = new StoredDeviceAuthorizationRequest(ClientId, [Scopes.OpenId], null, UserCode)
        {
            Status = DeviceAuthorizationStatus.Pending,
            ExpiresAt = _currentTime.AddMinutes(15)
        };

        _storage.Setup(s => s.TryGetByDeviceCodeAsync(TestTenant.Matched, DeviceCode)).ReturnsAsync(deviceRequest);

        var pollKey = new EntityStorageKeyFactory().DeviceAuthorizationNextPollKey(SingleIssuer.Tenant, DeviceCode);
        await _pollSchedule.SetNextPollAtAsync(pollKey, _currentTime, TimeSpan.FromMinutes(15));

        var result = await _handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.AuthorizationPending, error.Error);
    }

    [Fact]
    public async Task PendingRequest_AfterTheInstantGiven_ShouldReturnAuthorizationPendingError()
    {
        var clientInfo = new ClientInfo(ClientId);
        var tokenRequest = new TokenRequest { DeviceCode = DeviceCode };

        var deviceRequest = new StoredDeviceAuthorizationRequest(ClientId, [Scopes.OpenId], null, UserCode)
        {
            Status = DeviceAuthorizationStatus.Pending,
            ExpiresAt = _currentTime.AddMinutes(15)
        };

        _storage.Setup(s => s.TryGetByDeviceCodeAsync(TestTenant.Matched, DeviceCode)).ReturnsAsync(deviceRequest);

        var pollKey = new EntityStorageKeyFactory().DeviceAuthorizationNextPollKey(SingleIssuer.Tenant, DeviceCode);
        await _pollSchedule.SetNextPollAtAsync(pollKey, _currentTime.AddSeconds(-1), TimeSpan.FromMinutes(15));

        var result = await _handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.AuthorizationPending, error.Error);
    }

    // RFC 8628 section 3.2: an expired device_code answers expired_token and is cleaned up; polling must not
    // keep it alive.
    [Fact]
    public async Task AuthorizeAsync_CodeExpired_ReturnsExpiredTokenAndRemoves()
    {
        var clientInfo = new ClientInfo(ClientId);
        var tokenRequest = new TokenRequest { DeviceCode = DeviceCode };

        var deviceRequest = new StoredDeviceAuthorizationRequest(ClientId, [Scopes.OpenId], null, UserCode)
        {
            Status = DeviceAuthorizationStatus.Pending,
            ExpiresAt = _currentTime.AddSeconds(-1),
        };

        _storage.Setup(s => s.TryGetByDeviceCodeAsync(TestTenant.Matched, DeviceCode)).ReturnsAsync(deviceRequest);
        _storage.Setup(s => s.RemoveAsync(TestTenant.Matched, DeviceCode)).Returns(Task.CompletedTask);

        var result = await _handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.ExpiredToken, error.Error);
        _storage.Verify(s => s.RemoveAsync(TestTenant.Matched, DeviceCode), Times.Once);
        _storage.Verify(
            s => s.UpdateAsync(It.IsAny<TenantDefinition>(), It.IsAny<Abblix.Oidc.Server.Features.DeviceAuthorization.DeviceAuthorizationReference>(), It.IsAny<StoredDeviceAuthorizationRequest>(), It.IsAny<TimeSpan>()),
            Times.Never);
    }

    // Bounded by the code's expiry: each early ask adds an interval, and a fast poller would otherwise be told
    // to slow down long after the code died.
    [Fact]
    public async Task TheInstantToldToAClient_NeverPassesTheCodesExpiry()
    {
        var clientInfo = new ClientInfo(ClientId);
        var tokenRequest = new TokenRequest { DeviceCode = DeviceCode };

        var expiresAt = _currentTime.AddSeconds(2);
        var deviceRequest = new StoredDeviceAuthorizationRequest(ClientId, [Scopes.OpenId], null, UserCode)
        {
            Status = DeviceAuthorizationStatus.Pending,
            ExpiresAt = expiresAt,
        };

        _storage.Setup(s => s.TryGetByDeviceCodeAsync(TestTenant.Matched, DeviceCode)).ReturnsAsync(deviceRequest);

        var pollKey = new EntityStorageKeyFactory().DeviceAuthorizationNextPollKey(SingleIssuer.Tenant, DeviceCode);
        await _pollSchedule.SetNextPollAtAsync(pollKey, _currentTime.AddSeconds(1), TimeSpan.FromSeconds(2));

        // Asked early, so the instant is pushed - one interval past where it stands is past expiry.
        var result = await _handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.SlowDown, error.Error);
        Assert.Equal(expiresAt, await _pollSchedule.TryGetNextPollAtAsync(pollKey));
    }

    // The poll keeps its schedule under its own key, so it never writes the request and cannot overwrite an
    // approval. The read count is left free: reading again only answers an arriving approval sooner.
    [Fact]
    public async Task PendingPoll_WritesNothingToTheRequest()
    {
        var clientInfo = new ClientInfo(ClientId);
        var tokenRequest = new TokenRequest { DeviceCode = DeviceCode };

        var pending = new StoredDeviceAuthorizationRequest(ClientId, [Scopes.OpenId], null, UserCode)
        {
            Status = DeviceAuthorizationStatus.Pending,
            ExpiresAt = _currentTime.AddMinutes(15),
        };

        _storage.Setup(s => s.TryGetByDeviceCodeAsync(TestTenant.Matched, DeviceCode)).ReturnsAsync(pending);

        var result = await _handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.AuthorizationPending, error.Error);

        _storage.Verify(
            s => s.UpdateAsync(It.IsAny<TenantDefinition>(), It.IsAny<Abblix.Oidc.Server.Features.DeviceAuthorization.DeviceAuthorizationReference>(), It.IsAny<StoredDeviceAuthorizationRequest>(), It.IsAny<TimeSpan>()),
            Times.Never);
    }

    // RFC 8628 section 3.2: each poll refreshes the cache TTL with the remaining lifetime, never the full one.
    [Fact]
    public async Task PendingPoll_CapsCacheTtlAtRemainingLifetime_NotFullCodeLifetime()
    {
        // Stored 12 minutes ago with a 15-minute lifetime, so only 3 minutes remain.
        var clientInfo = new ClientInfo(ClientId);
        var tokenRequest = new TokenRequest { DeviceCode = DeviceCode };

        var deviceRequest = new StoredDeviceAuthorizationRequest(ClientId, [Scopes.OpenId], null, UserCode)
        {
            Status = DeviceAuthorizationStatus.Pending,
            ExpiresAt = _currentTime.AddMinutes(3),
        };

        TimeSpan capturedTtl = default;
        _storage.Setup(s => s.TryGetByDeviceCodeAsync(TestTenant.Matched, DeviceCode)).ReturnsAsync(deviceRequest);

        // The span reaches the poll schedule, not the request.
        var schedule = new Mock<IPollScheduleStore>(MockBehavior.Loose);
        schedule
            .Setup(s => s.SetNextPollAtAsync(
                It.IsAny<string>(), It.IsAny<DateTimeOffset>(), It.IsAny<TimeSpan>()))
            .Callback<string, DateTimeOffset, TimeSpan>((_, _, ttl) => capturedTtl = ttl)
            .Returns(Task.CompletedTask);

        var handler = new DeviceCodeGrantHandler(
            NullLogger<DeviceCodeGrantHandler>.Instance,
            _storage.Object,
            schedule.Object,
            new EntityStorageKeyFactory(),
            StubAuthorizationDetailsPolicy.Accepting,
            new FakeTimeProvider(_currentTime),
            Options.Create(new OidcOptions
            {
                DeviceAuthorization = new DeviceAuthorizationOptions
                {
                    CodeLifetime = TimeSpan.FromMinutes(15),
                    PollingInterval = _pollingInterval,
                    DeviceCodeLength = 32,
                    UserCodeLength = 8,
                    VerificationUri = new Uri("https://example.com/device"),
                },
            }));

        var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        // The entry lives for the remainder, so polling cannot keep anything keyed beside it past the expiry.
        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.AuthorizationPending, error.Error);
        Assert.Equal(TimeSpan.FromMinutes(3), capturedTtl);
    }

    // A host can write this record through public setters, and the claim spends the code, so only the log tells
    // what happened. RFC 8628 section 3.5 admits the invalid_grant of RFC 6749 section 5.2.
    [Fact]
    public async Task AuthorizedRecordWithNoGrant_IsRefusedRatherThanThrown()
    {
        var clientInfo = new ClientInfo(ClientId);
        var tokenRequest = new TokenRequest { DeviceCode = DeviceCode };

        var deviceRequest = new StoredDeviceAuthorizationRequest(ClientId, [Scopes.OpenId], null, UserCode)
        {
            Status = DeviceAuthorizationStatus.Authorized,
            AuthorizedGrant = null,
            ExpiresAt = _currentTime.AddMinutes(15),
        };

        _storage.Setup(storage => storage.TryGetByDeviceCodeAsync(TestTenant.Matched, DeviceCode)).ReturnsAsync(deviceRequest);
        _storage.Setup(storage => storage.RemoveAsync(TestTenant.Matched, DeviceCode)).Returns(Task.CompletedTask);

        var result = await _handler.AuthorizeAsync(
            SingleIssuer.Tenant,
            tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidGrant, error.Error);
        _storage.Verify(storage => storage.RemoveAsync(TestTenant.Matched, DeviceCode), Times.Once);
    }
}
