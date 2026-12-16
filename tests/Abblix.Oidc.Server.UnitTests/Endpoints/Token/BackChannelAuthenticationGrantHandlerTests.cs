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
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Token.Grants;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.BackChannelAuthentication.GrantProcessors;
using Abblix.Oidc.Server.Features.BackChannelAuthentication.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.PairwiseIdentifiers;
using Abblix.Oidc.Server.Features.RandomGenerators;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Microsoft.Extensions.DependencyInjection;
using Abblix.Oidc.Server.Common.Implementation;
using Abblix.Oidc.Server.Features.Storages;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Moq;
using Abblix.Oidc;
using Xunit;
using CibaStorage = Abblix.Oidc.Server.Features.BackChannelAuthentication.BackChannelRequestStorage;
using BackChannelAuthenticationRequest = Abblix.Oidc.Server.Features.BackChannelAuthentication.BackChannelAuthenticationRequest;
using BackChannelAuthenticationStatus = Abblix.Oidc.Server.Features.BackChannelAuthentication.BackChannelAuthenticationStatus;
using Abblix.Oidc.Server.Features.MultiTenancy;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Token;

public partial class BackChannelAuthenticationGrantHandlerTests
{
    private const string ClientId = "ciba_client_123";
    private const string AuthReqId = "auth_req_abc123";
    private const string UserId = "user_456";

    private readonly Mock<IBackChannelRequestStorage> _storage;
    private readonly IAuthorizationGrantHandler _handler;

    private readonly IPollScheduleStore _pollSchedule = NewPollSchedule();

    private static readonly string PollKey =
        new EntityStorageKeyFactory().BackChannelAuthenticationNextPollKey(SingleIssuer.Tenant, AuthReqId);
    private readonly DateTimeOffset _currentTime = new(2024, 1, 1, 12, 0, 0, TimeSpan.Zero);

    // Over a real memory cache, so the next read sees what the handler wrote.
    private static IPollScheduleStore NewPollSchedule()
        => new PollScheduleStore(
            new DistributedCacheStorage(
                new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions())),
                new ProtobufSerializer()));

    public BackChannelAuthenticationGrantHandlerTests()
    {
        _storage = new Mock<IBackChannelRequestStorage>(MockBehavior.Strict);
        var timeProvider = new FakeTimeProvider(_currentTime);

        var options = Options.Create(new OidcOptions
        {
            BackChannelAuthentication = new BackChannelAuthenticationOptions
            {
                UseLongPolling = false,
            }
        });

        var serviceProvider = CreateMockServiceProvider(_storage.Object);

        _handler = new SpendingGrantHandler(new BackChannelAuthenticationGrantHandler(
            _storage.Object,
            _pollSchedule,
            new EntityStorageKeyFactory(),
            timeProvider,
            options,
            serviceProvider));
    }

    // A public client's subject is the session's own, keeping the pairwise comparison out of these cases.
    private static ISubjectTypeConverter PublicSubjects()
    {
        var converter = new Mock<ISubjectTypeConverter>(MockBehavior.Strict);
        converter
            .Setup(c => c.Convert(TestTenant.Matched, It.IsAny<string>(), It.IsAny<ClientInfo>()))
            .Returns((TenantDefinition _, string subject, ClientInfo _) => subject);

        return converter.Object;
    }

    private static IServiceProvider CreateMockServiceProvider(
        IBackChannelRequestStorage storage,
        StubAuthorizationDetailsPolicy? policy = null)
    {
        return new TestServiceProvider(storage, policy);
    }

    private class TestServiceProvider(
        IBackChannelRequestStorage storage,
        StubAuthorizationDetailsPolicy? policy = null) : IKeyedServiceProvider
    {
        private readonly IBackChannelGrantProcessor _pollProcessor = new PollModeGrantProcessor(storage);
        private readonly IBackChannelGrantProcessor _pingProcessor = new PingModeGrantProcessor(storage);
        private readonly IBackChannelGrantProcessor _pushProcessor = new PushModeGrantProcessor();

        private readonly BackChannelGrantRedeemer _redeemer = new(
            NullLoggerFactory.Instance,
            PublicSubjects(),
            policy ?? StubAuthorizationDetailsPolicy.Accepting);

        public object? GetKeyedService(Type serviceType, object? serviceKey)
        {
            if (serviceType != typeof(IBackChannelGrantProcessor))
                return null;

            return serviceKey switch
            {
                BackchannelTokenDeliveryModes.Poll => _pollProcessor,
                BackchannelTokenDeliveryModes.Ping => _pingProcessor,
                BackchannelTokenDeliveryModes.Push => _pushProcessor,
                _ => null
            };
        }

        public object GetRequiredKeyedService(Type serviceType, object? serviceKey)
        {
            return GetKeyedService(serviceType, serviceKey)
                ?? throw new InvalidOperationException($"Service {serviceType} with key {serviceKey} not found");
        }

        public object? GetService(Type serviceType)
        {
            return serviceType == typeof(BackChannelGrantRedeemer) ? _redeemer : null;
        }
    }

    // RFC 6749 section 5.2: a token request without the required auth_req_id parameter is invalid_request.
    [Fact]
    public async Task AuthorizeAsync_MissingAuthenticationRequestId_ReturnsInvalidRequest()
    {
        var result = await _handler.AuthorizeAsync(SingleIssuer.Tenant, new TokenRequest(), new ClientInfo(ClientId), Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
    }

    // The mode is optional metadata, so this state is registrable. The client has authenticated, hence
    // unauthorized_client: invalid_client would answer 401 to credentials that worked (RFC 6749 section 5.2).
    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("carrier-pigeon")]
    public async Task AuthorizeAsync_WithNoUsableDeliveryMode_ReturnsUnauthorizedClient(string? deliveryMode)
    {
        // No storage stub: the registered metadata alone decides. The explicit check below survives a relaxed mock.
        var tokenRequest = new TokenRequest { AuthenticationRequestId = AuthReqId };
        var clientInfo = new ClientInfo(ClientId) { BackChannelTokenDeliveryMode = deliveryMode };

        var result = await _handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.UnauthorizedClient, error.Error);
        _storage.Verify(s => s.TryGetAsync(It.IsAny<TenantDefinition>(), It.IsAny<string>()), Times.Never);
    }

    [Fact]
    public void GrantTypesSupported_ShouldContainCiba()
    {
        var supportedGrantTypes = _handler.GrantTypesSupported;

        Assert.Contains(GrantTypes.Ciba, supportedGrantTypes);
    }

    [Fact]
    public async Task AuthenticatedRequest_ShouldReturnGrantAndRemoveFromStorage()
    {
        var clientInfo = new ClientInfo(ClientId)
        {
            BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Poll,
        };
        var tokenRequest = new TokenRequest { AuthenticationRequestId = AuthReqId };

        var expectedGrant = new AuthorizedGrant(
            new AuthSession(UserId, "session_123", _currentTime, "backchannel"),
            new AuthorizationContext(ClientId, [Scopes.OpenId], null));

        var authRequest = new BackChannelAuthenticationRequest(expectedGrant, TimeProvider.System.GetUtcNow().AddMinutes(5))
        {
            Status = BackChannelAuthenticationStatus.Authenticated
        };

        _storage.Setup(s => s.TryGetAsync(TestTenant.Matched, AuthReqId)).ReturnsAsync(authRequest);
        _storage.Setup(s => s.TryRemoveAsync(TestTenant.Matched, AuthReqId)).ReturnsAsync(authRequest);

        var result = await _handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.NotNull(grant);
        Assert.Equal(UserId, grant.AuthSession.Subject);
        Assert.Equal(ClientId, grant.Context.ClientId);

        _storage.Verify(s => s.TryRemoveAsync(TestTenant.Matched, AuthReqId), Times.Once);
    }

    // The redemption judges the grant again: a host writes storage through the public seam and can replace
    // the grant after completion, or never call the completion path at all.
    [Fact]
    public async Task AuthenticatedRequest_WhoseGrantWidensTheRequest_ReturnsAccessDenied()
    {
        var clientInfo = new ClientInfo(ClientId)
        {
            BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Poll,
        };
        var tokenRequest = new TokenRequest { AuthenticationRequestId = AuthReqId };

        var widened = new AuthorizedGrant(
            new AuthSession(UserId, "session_123", _currentTime, "backchannel"),
            new AuthorizationContext(ClientId, [Scopes.OpenId], null)
            {
                AuthorizationDetails = new JsonArray(
                    new JsonObject { ["type"] = "account_information" },
                    new JsonObject { ["type"] = "payment_initiation" }),
            });

        var authRequest = new BackChannelAuthenticationRequest(widened, _currentTime.AddMinutes(5))
        {
            Status = BackChannelAuthenticationStatus.Authenticated,
            RequestedAuthorizationDetails =
                new JsonArray(new JsonObject { ["type"] = "account_information" }),
        };

        _storage.Setup(s => s.TryGetAsync(TestTenant.Matched, AuthReqId)).ReturnsAsync(authRequest);
        _storage.Setup(s => s.TryRemoveAsync(TestTenant.Matched, AuthReqId)).ReturnsAsync(authRequest);

        var result = await _handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.AccessDenied, error.Error);

        // Refused before the request is consumed: an irreversible removal is not spent on a grant that
        // was never going to be issued.
        _storage.Verify(s => s.TryRemoveAsync(It.IsAny<TenantDefinition>(), AuthReqId), Times.Never);
    }

    // Only the per-type validator sees raised content in a requested type (RFC 9396 section 6.1). The code is
    // the one section 14.6 registers, not access_denied, which CIBA Core section 11 keeps for the end user.
    [Fact]
    public async Task AuthenticatedRequest_WhoseGrantTheValidatorRefuses_IsNotRedeemed()
    {
        var policy = StubAuthorizationDetailsPolicy.Refusing("instructedAmount exceeds the ceiling");
        var handler = HandlerWith(policy);

        var granted = new JsonArray(new JsonObject { ["type"] = "payment_initiation" });
        var authRequest = new BackChannelAuthenticationRequest(
            GrantWithDetails(granted), _currentTime.AddMinutes(5))
        {
            Status = BackChannelAuthenticationStatus.Authenticated,
            RequestedAuthorizationDetails =
                new JsonArray(new JsonObject { ["type"] = "payment_initiation" }),
        };

        _storage.Setup(s => s.TryGetAsync(TestTenant.Matched, AuthReqId)).ReturnsAsync(authRequest);
        _storage.Setup(s => s.TryRemoveAsync(TestTenant.Matched, AuthReqId)).ReturnsAsync(authRequest);

        var result = await handler.AuthorizeAsync(
            SingleIssuer.Tenant,
            new TokenRequest { AuthenticationRequestId = AuthReqId },
            new ClientInfo(ClientId) { BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Poll },
            Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidAuthorizationDetails, error.Error);

        // The validator's words may name a tenant or a configuration key, so they go to the log and a fixed string
        // goes on the wire.
        Assert.DoesNotContain("instructedAmount", error.ErrorDescription, StringComparison.Ordinal);
    }

    // Apply while forming a grant, check while spending one: the end user approved this one out of band, so a
    // narrowing validator refuses it, or the deployment would issue more than it permits.
    [Fact]
    public async Task AuthenticatedRequest_WhoseGrantTheValidatorWouldNarrow_IsNotRedeemed()
    {
        var policy = StubAuthorizationDetailsPolicy.Capping("instructedAmount", "100");
        var handler = HandlerWith(policy);

        var granted = new JsonArray(new JsonObject
        {
            ["type"] = "payment_initiation",
            ["instructedAmount"] = "5000",
        });

        var authRequest = new BackChannelAuthenticationRequest(
            GrantWithDetails(granted), _currentTime.AddMinutes(5))
        {
            Status = BackChannelAuthenticationStatus.Authenticated,
            RequestedAuthorizationDetails =
                new JsonArray(new JsonObject { ["type"] = "payment_initiation" }),
        };

        _storage.Setup(s => s.TryGetAsync(TestTenant.Matched, AuthReqId)).ReturnsAsync(authRequest);
        _storage.Setup(s => s.TryRemoveAsync(TestTenant.Matched, AuthReqId)).ReturnsAsync(authRequest);

        var result = await handler.AuthorizeAsync(
            SingleIssuer.Tenant,
            new TokenRequest { AuthenticationRequestId = AuthReqId },
            new ClientInfo(ClientId) { BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Poll },
            Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidAuthorizationDetails, error.Error);

        // And the grant is left as it was found: refused, not rewritten.
        Assert.Equal("5000", granted[0]!["instructedAmount"]!.GetValue<string>());
    }

    // The request is taken only once tokens are issued, so giving up spends nothing.
    [Fact]
    public async Task AnAbandonedTokenRequest_GivesUpWithoutTakingTheRequest()
    {
        var policy = StubAuthorizationDetailsPolicy.HonouringCancellation;
        var handler = HandlerWith(policy);

        var authRequest = new BackChannelAuthenticationRequest(
            GrantWithDetails(new JsonArray(new JsonObject { ["type"] = "payment_initiation" })),
            _currentTime.AddMinutes(5))
        {
            Status = BackChannelAuthenticationStatus.Authenticated,
            RequestedAuthorizationDetails =
                new JsonArray(new JsonObject { ["type"] = "payment_initiation" }),
        };

        _storage.Setup(s => s.TryGetAsync(TestTenant.Matched, AuthReqId)).ReturnsAsync(authRequest);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => handler.AuthorizeAsync(
            SingleIssuer.Tenant,
            new TokenRequest { AuthenticationRequestId = AuthReqId },
            new ClientInfo(ClientId) { BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Poll },
            Mock.Of<IClientInfoProvider>(), new CancellationToken(canceled: true)));

        Assert.Equal(1, policy.GrantedCalls);
        Assert.Same(authRequest.RequestedAuthorizationDetails, policy.LastRequested);
        _storage.Verify(s => s.TryRemoveAsync(TestTenant.Matched, AuthReqId), Times.Never);
    }

    private AuthorizedGrant GrantWithDetails(JsonArray details)
        => new(
            new AuthSession(UserId, "session_123", _currentTime, "backchannel"),
            new AuthorizationContext(ClientId, [Scopes.OpenId], null) { AuthorizationDetails = details });

    private IAuthorizationGrantHandler HandlerWith(StubAuthorizationDetailsPolicy policy)
        => new SpendingGrantHandler(new BackChannelAuthenticationGrantHandler(
            _storage.Object,
            NewPollSchedule(),
            new EntityStorageKeyFactory(),
            new FakeTimeProvider(_currentTime),
            Options.Create(new OidcOptions
            {
                BackChannelAuthentication = new BackChannelAuthenticationOptions { UseLongPolling = false },
            }),
            CreateMockServiceProvider(_storage.Object, policy)));

    // CIBA Core section 11: "If the auth_req_id is invalid or was issued to another Client, an invalid_grant
    // error MUST be returned"
    [Fact]
    public async Task RequestNotFound_ShouldReturnInvalidGrantError()
    {
        var clientInfo = new ClientInfo(ClientId) { BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Poll };
        var tokenRequest = new TokenRequest { AuthenticationRequestId = AuthReqId };

        _storage.Setup(s => s.TryGetAsync(TestTenant.Matched, AuthReqId)).ReturnsAsync((BackChannelAuthenticationRequest?)null);

        var result = await _handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidGrant, error.Error);
    }

    // The expiry in an id is the client's to write, so reading it would answer expired_token to an id nobody
    // issued; CIBA Core section 11 requires invalid_grant.
    [Fact]
    public async Task RequestNotFound_CarryingAPastInstant_IsStillAnInvalidGrant()
    {
        var authReqId = ExpiringIdentifier.Compose(AuthReqId, _currentTime.AddMinutes(-1));
        _storage.Setup(s => s.TryGetAsync(TestTenant.Matched, authReqId)).ReturnsAsync((BackChannelAuthenticationRequest?)null);

        var result = await _handler.AuthorizeAsync(
            SingleIssuer.Tenant,
            new TokenRequest { AuthenticationRequestId = authReqId },
            new ClientInfo(ClientId) { BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Poll },
            Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidGrant, error.Error);
    }

    // CIBA Core section 11: an auth_req_id issued to another Client is an invalid_grant.
    [Fact]
    public async Task WrongClient_PendingRequest_ShouldReturnInvalidGrantError()
    {
        var wrongClientInfo = new ClientInfo("different_client_456") { BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Poll };
        var tokenRequest = new TokenRequest { AuthenticationRequestId = AuthReqId };

        var expectedGrant = new AuthorizedGrant(
            new AuthSession(UserId, "session_123", _currentTime, "backchannel"),
            new AuthorizationContext(ClientId, [Scopes.OpenId], null));

        var authRequest = new BackChannelAuthenticationRequest(expectedGrant, TimeProvider.System.GetUtcNow().AddMinutes(5))
        {
            Status = BackChannelAuthenticationStatus.Pending
        };

        _storage.Setup(s => s.TryGetAsync(TestTenant.Matched, AuthReqId)).ReturnsAsync(authRequest);

        var result = await _handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, wrongClientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidGrant, error.Error);
        Assert.Contains("issued to another client", error.ErrorDescription, StringComparison.OrdinalIgnoreCase);
    }

    // The instant moves further out rather than being reset from now: a reset would let a client polling
    // continuously keep it one interval ahead forever.
    [Fact]
    public async Task PendingRequest_PolledTooEarly_ShouldReturnSlowDownError()
    {
        var clientInfo = new ClientInfo(ClientId) { BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Poll };
        var tokenRequest = new TokenRequest { AuthenticationRequestId = AuthReqId };

        var expectedGrant = new AuthorizedGrant(
            new AuthSession(UserId, "session_123", _currentTime, "backchannel"),
            new AuthorizationContext(ClientId, [Scopes.OpenId], null));

        var authRequest = new BackChannelAuthenticationRequest(expectedGrant, TimeProvider.System.GetUtcNow().AddMinutes(5))
        {
            Status = BackChannelAuthenticationStatus.Pending,
        };

        _storage.Setup(s => s.TryGetAsync(TestTenant.Matched, AuthReqId)).ReturnsAsync(authRequest);
        await _pollSchedule.SetNextPollAtAsync(PollKey, _currentTime.AddSeconds(5), TimeSpan.FromMinutes(5));

        var result = await _handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        // slow_down (polled too fast, CIBA Core section 11) is the stable wire contract; the human-readable
        // description is free to change, so the test pins the error code only.
        Assert.Equal(ErrorCodes.SlowDown, error.Error);

        Assert.Equal(_currentTime.AddSeconds(10), await _pollSchedule.TryGetNextPollAtAsync(PollKey));

        // The authentication itself is untouched, so nothing a poll does can overwrite a completion.
        _storage.Verify(
            s => s.UpdateAsync(It.IsAny<TenantDefinition>(), It.IsAny<string>(), It.IsAny<BackChannelAuthenticationRequest>(), It.IsAny<TimeSpan>()),
            Times.Never);
    }

    // Capped at the request's expiry: each early ask adds an interval, and a fast poller would otherwise be
    // told to slow down long after the request died.
    [Fact]
    public async Task TheInstantToldToAClient_NeverPassesTheRequestsExpiry()
    {
        var clientInfo = new ClientInfo(ClientId) { BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Poll };
        var tokenRequest = new TokenRequest { AuthenticationRequestId = AuthReqId };

        var grant = new AuthorizedGrant(
            new AuthSession(UserId, "session_123", _currentTime, "backchannel"),
            new AuthorizationContext(ClientId, [Scopes.OpenId], null));

        var expiresAt = _currentTime.AddSeconds(2);
        var authRequest = new BackChannelAuthenticationRequest(grant, expiresAt)
        {
            Status = BackChannelAuthenticationStatus.Pending,
        };

        _storage.Setup(s => s.TryGetAsync(TestTenant.Matched, AuthReqId)).ReturnsAsync(authRequest);
        await _pollSchedule.SetNextPollAtAsync(PollKey, _currentTime.AddSeconds(1), TimeSpan.FromSeconds(2));

        var result = await _handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.SlowDown, error.Error);
        Assert.Equal(expiresAt, await _pollSchedule.TryGetNextPollAtAsync(PollKey));
    }

    [Fact]
    public async Task APendingRequestPolledAfterItsExpiry_IsRemovedFromItsTenantAndAnsweredExpired()
    {
        var clientInfo = new ClientInfo(ClientId) { BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Poll };
        var tokenRequest = new TokenRequest { AuthenticationRequestId = AuthReqId };

        var grant = new AuthorizedGrant(
            new AuthSession(UserId, "session_123", _currentTime, "backchannel"),
            new AuthorizationContext(ClientId, [Scopes.OpenId], null));

        var authRequest = new BackChannelAuthenticationRequest(grant, _currentTime.AddSeconds(-1))
        {
            Status = BackChannelAuthenticationStatus.Pending,
        };

        _storage.Setup(s => s.TryGetAsync(TestTenant.Matched, AuthReqId)).ReturnsAsync(authRequest);
        _storage.Setup(s => s.TryRemoveAsync(TestTenant.Matched, AuthReqId)).ReturnsAsync(authRequest);

        var result = await _handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.ExpiredToken, error.Error);
        _storage.Verify(s => s.TryRemoveAsync(TestTenant.Matched, AuthReqId), Times.Once);
    }

    // CIBA Core 1.0 section 7.3: "A Client calling the token endpoint with an expired auth_req_id will receive
    // an error", however long the host kept the approval.
    [Fact]
    public async Task AnAuthenticatedRequestPolledAfterItsExpiry_IsRemovedAndAnsweredExpired()
    {
        var clientInfo = new ClientInfo(ClientId) { BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Poll };
        var tokenRequest = new TokenRequest { AuthenticationRequestId = AuthReqId };

        var grant = new AuthorizedGrant(
            new AuthSession(UserId, "session_123", _currentTime, "backchannel"),
            new AuthorizationContext(ClientId, [Scopes.OpenId], null));

        var authRequest = new BackChannelAuthenticationRequest(grant, _currentTime)
        {
            Status = BackChannelAuthenticationStatus.Authenticated,
        };

        _storage.Setup(s => s.TryGetAsync(TestTenant.Matched, AuthReqId)).ReturnsAsync(authRequest);
        _storage.Setup(s => s.TryRemoveAsync(TestTenant.Matched, AuthReqId)).ReturnsAsync(authRequest);

        var result = await _handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.ExpiredToken, error.Error);
        _storage.Verify(s => s.TryRemoveAsync(TestTenant.Matched, AuthReqId), Times.Once);
    }

    [Fact]
    public async Task AnApprovalFoundOnTheSecondReadAfterItsExpiry_IsRemovedAndAnsweredExpired()
    {
        var clientInfo = new ClientInfo(ClientId) { BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Poll };
        var tokenRequest = new TokenRequest { AuthenticationRequestId = AuthReqId };

        var grant = new AuthorizedGrant(
            new AuthSession(UserId, "session_123", _currentTime, "backchannel"),
            new AuthorizationContext(ClientId, [Scopes.OpenId], null));

        var pending = new BackChannelAuthenticationRequest(grant, _currentTime.AddSeconds(1))
        {
            Status = BackChannelAuthenticationStatus.Pending,
        };
        var approvedAfterItsExpiry = new BackChannelAuthenticationRequest(grant, _currentTime)
        {
            Status = BackChannelAuthenticationStatus.Authenticated,
        };

        _storage.SetupSequence(s => s.TryGetAsync(TestTenant.Matched, AuthReqId))
            .ReturnsAsync(pending)
            .ReturnsAsync(approvedAfterItsExpiry);
        _storage.Setup(s => s.TryRemoveAsync(TestTenant.Matched, AuthReqId)).ReturnsAsync(approvedAfterItsExpiry);

        var result = await _handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.ExpiredToken, error.Error);
        _storage.Verify(s => s.TryRemoveAsync(TestTenant.Matched, AuthReqId), Times.Once);
    }

    // A real store, as the claim is about two callers meeting at one key: the completion runs whole inside the
    // handler's read, the one interleaving where a read-modify-write loses it.
    [Fact]
    public async Task ACompletionLandingInsideAPoll_IsNotLost()
    {
        var cache = new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));

        var grant = new AuthorizedGrant(
            new AuthSession(UserId, "session_123", _currentTime, "backchannel"),
            new AuthorizationContext(ClientId, [Scopes.OpenId], null));

        // The id the storage hands out, which is what the client polls with and the key the read is watched at
        var authReqId = await CibaStorageOver(RealStorage(cache)).StoreAsync(
            SingleIssuer.Tenant,
            new BackChannelAuthenticationRequest(grant, _currentTime.AddMinutes(5))
            {
                Status = BackChannelAuthenticationStatus.Pending,
            },
            TimeSpan.FromMinutes(5));

        var requestKey = new EntityStorageKeyFactory().BackChannelAuthenticationRequestKey(SingleIssuer.Tenant, authReqId);
        var watched = new LetsAnotherCallerIn(RealStorage(cache), requestKey);
        var requests = CibaStorageOver(watched.Storage);

        // What the user completing authentication elsewhere does, timed to land inside the handler's read.
        watched.OnNextReadOf(async () =>
        {
            var completing = CibaStorageOver(RealStorage(cache));
            var request = await completing.TryGetAsync(SingleIssuer.Tenant, authReqId);
            request!.Status = BackChannelAuthenticationStatus.Authenticated;
            await completing.UpdateAsync(SingleIssuer.Tenant, authReqId, request, TimeSpan.FromMinutes(5));
        });

        var result = await HandlerOver(requests).AuthorizeAsync(
            SingleIssuer.Tenant,
            new TokenRequest { AuthenticationRequestId = authReqId },
            new ClientInfo(ClientId) { BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Poll },
            Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var issued));
        Assert.Equal(ClientId, issued.Context.ClientId);

        // And the request is spent, so a second poll cannot be answered with the same grant.
        Assert.Null(await CibaStorageOver(RealStorage(cache)).TryGetAsync(SingleIssuer.Tenant, authReqId));
    }

    private static IEntityStorage RealStorage(IDistributedCache cache)
        => new DistributedCacheStorage(cache, new ProtobufSerializer());

    private static IBackChannelRequestStorage CibaStorageOver(IEntityStorage storage)
    {
        var ids = new Mock<IAuthenticationRequestIdGenerator>(MockBehavior.Strict);
        ids.Setup(g => g.GenerateAuthenticationRequestId()).Returns(AuthReqId);

        return new CibaStorage(storage, ids.Object, new EntityStorageKeyFactory());
    }

    private IAuthorizationGrantHandler HandlerOver(IBackChannelRequestStorage requests)
        => new SpendingGrantHandler(new BackChannelAuthenticationGrantHandler(
            requests,
            NewPollSchedule(),
            new EntityStorageKeyFactory(),
            new FakeTimeProvider(_currentTime),
            Options.Create(new OidcOptions
            {
                BackChannelAuthentication = new BackChannelAuthenticationOptions { UseLongPolling = false },
            }),
            new TestServiceProvider(requests)));

    [Fact]
    public async Task PendingRequest_NormalPoll_ShouldReturnAuthorizationPendingError()
    {
        var clientInfo = new ClientInfo(ClientId) { BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Poll };
        var tokenRequest = new TokenRequest { AuthenticationRequestId = AuthReqId };

        var expectedGrant = new AuthorizedGrant(
            new AuthSession(UserId, "session_123", _currentTime, "backchannel"),
            new AuthorizationContext(ClientId, [Scopes.OpenId], null));

        var authRequest = new BackChannelAuthenticationRequest(expectedGrant, TimeProvider.System.GetUtcNow().AddMinutes(5))
        {
            Status = BackChannelAuthenticationStatus.Pending,
        };

        // Nothing seeded: no instant means the client may ask now.
        _storage.Setup(s => s.TryGetAsync(TestTenant.Matched, AuthReqId)).ReturnsAsync(authRequest);

        var result = await _handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.AuthorizationPending, error.Error);
        Assert.Contains("pending", error.ErrorDescription, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("5 seconds", error.ErrorDescription, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task PendingRequest_AfterTheInstantGiven_ShouldReturnAuthorizationPendingError()
    {
        var clientInfo = new ClientInfo(ClientId) { BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Poll };
        var tokenRequest = new TokenRequest { AuthenticationRequestId = AuthReqId };

        var expectedGrant = new AuthorizedGrant(
            new AuthSession(UserId, "session_123", _currentTime, "backchannel"),
            new AuthorizationContext(ClientId, [Scopes.OpenId], null));

        var authRequest = new BackChannelAuthenticationRequest(expectedGrant, TimeProvider.System.GetUtcNow().AddMinutes(5))
        {
            Status = BackChannelAuthenticationStatus.Pending,
        };

        _storage.Setup(s => s.TryGetAsync(TestTenant.Matched, AuthReqId)).ReturnsAsync(authRequest);
        await _pollSchedule.SetNextPollAtAsync(PollKey, _currentTime.AddSeconds(-1), TimeSpan.FromMinutes(5));

        var result = await _handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.AuthorizationPending, error.Error);
    }

    [Fact]
    public async Task DeniedRequest_ShouldReturnAccessDeniedError()
    {
        var clientInfo = new ClientInfo(ClientId) { BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Poll };
        var tokenRequest = new TokenRequest { AuthenticationRequestId = AuthReqId };

        var expectedGrant = new AuthorizedGrant(
            new AuthSession(UserId, "session_123", _currentTime, "backchannel"),
            new AuthorizationContext(ClientId, [Scopes.OpenId], null));

        var authRequest = new BackChannelAuthenticationRequest(expectedGrant, TimeProvider.System.GetUtcNow().AddMinutes(5))
        {
            Status = BackChannelAuthenticationStatus.Denied
        };

        _storage.Setup(s => s.TryGetAsync(TestTenant.Matched, AuthReqId)).ReturnsAsync(authRequest);

        var result = await _handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.AccessDenied, error.Error);
        Assert.Contains("denied", error.ErrorDescription, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task MissingAuthRequestId_ShouldCallParameterValidator()
    {
        var clientInfo = new ClientInfo(ClientId) { BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Poll };
        var tokenRequest = new TokenRequest { AuthenticationRequestId = null };

        _storage.Setup(s => s.TryGetAsync(TestTenant.Matched, null!)).ReturnsAsync((BackChannelAuthenticationRequest?)null);

        var result = await _handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out _));
    }

    [Fact]
    public async Task AuthenticatedRequest_ShouldRemoveFromStorageOnlyOnce()
    {
        var clientInfo = new ClientInfo(ClientId)
        {
            BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Poll,
        };
        var tokenRequest = new TokenRequest { AuthenticationRequestId = AuthReqId };

        var expectedGrant = new AuthorizedGrant(
            new AuthSession(UserId, "session_123", _currentTime, "backchannel"),
            new AuthorizationContext(ClientId, [Scopes.OpenId], null));

        var authRequest = new BackChannelAuthenticationRequest(expectedGrant, TimeProvider.System.GetUtcNow().AddMinutes(5))
        {
            Status = BackChannelAuthenticationStatus.Authenticated
        };

        _storage.Setup(s => s.TryGetAsync(TestTenant.Matched, AuthReqId)).ReturnsAsync(authRequest);
        _storage.Setup(s => s.TryRemoveAsync(TestTenant.Matched, AuthReqId)).ReturnsAsync(authRequest);

        await _handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        _storage.Verify(s => s.TryRemoveAsync(TestTenant.Matched, AuthReqId), Times.Once);
    }

    [Fact]
    public async Task PendingRequest_ShouldNotRemoveFromStorage()
    {
        var clientInfo = new ClientInfo(ClientId) { BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Poll };
        var tokenRequest = new TokenRequest { AuthenticationRequestId = AuthReqId };

        var expectedGrant = new AuthorizedGrant(
            new AuthSession(UserId, "session_123", _currentTime, "backchannel"),
            new AuthorizationContext(ClientId, [Scopes.OpenId], null));

        var authRequest = new BackChannelAuthenticationRequest(expectedGrant, TimeProvider.System.GetUtcNow().AddMinutes(5))
        {
            Status = BackChannelAuthenticationStatus.Pending
        };

        _storage.Setup(s => s.TryGetAsync(TestTenant.Matched, AuthReqId)).ReturnsAsync(authRequest);
        _storage.Setup(s => s.UpdateAsync(TestTenant.Matched, It.IsAny<string>(), It.IsAny<BackChannelAuthenticationRequest>(), It.IsAny<TimeSpan>())).Returns(Task.CompletedTask);

        await _handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        _storage.Verify(s => s.TryRemoveAsync(It.IsAny<TenantDefinition>(), It.IsAny<string>()), Times.Never);
    }

    [Fact]
    public async Task AuthenticatedRequest_ShouldPreserveGrantInformation()
    {
        var clientInfo = new ClientInfo(ClientId) { BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Poll };
        var tokenRequest = new TokenRequest { AuthenticationRequestId = AuthReqId };

        var sessionId = "session_xyz";
        var authTime = _currentTime.AddMinutes(-5);
        var scope = new[] { Scopes.OpenId, Scopes.Profile };

        var expectedGrant = new AuthorizedGrant(
            new AuthSession(UserId, sessionId, authTime, "backchannel"),
            new AuthorizationContext(ClientId, scope, null));

        var authRequest = new BackChannelAuthenticationRequest(expectedGrant, TimeProvider.System.GetUtcNow().AddMinutes(5))
        {
            Status = BackChannelAuthenticationStatus.Authenticated
        };

        _storage.Setup(s => s.TryGetAsync(TestTenant.Matched, AuthReqId)).ReturnsAsync(authRequest);
        _storage.Setup(s => s.TryRemoveAsync(TestTenant.Matched, AuthReqId)).ReturnsAsync(authRequest);

        var result = await _handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.Equal(UserId, grant.AuthSession.Subject);
        Assert.Equal(sessionId, grant.AuthSession.SessionId);
        Assert.Equal(authTime, grant.AuthSession.AuthenticationTime);
        Assert.Equal("backchannel", grant.AuthSession.IdentityProvider);
        Assert.Equal(ClientId, grant.Context.ClientId);
        Assert.Equal(scope, grant.Context.Scope);
    }

    [Fact]
    public async Task PendingRequest_ExactlyAtTheInstantGiven_ShouldReturnAuthorizationPending()
    {
        var clientInfo = new ClientInfo(ClientId) { BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Poll };
        var tokenRequest = new TokenRequest { AuthenticationRequestId = AuthReqId };

        var expectedGrant = new AuthorizedGrant(
            new AuthSession(UserId, "session_123", _currentTime, "backchannel"),
            new AuthorizationContext(ClientId, [Scopes.OpenId], null));

        var authRequest = new BackChannelAuthenticationRequest(expectedGrant, TimeProvider.System.GetUtcNow().AddMinutes(5))
        {
            Status = BackChannelAuthenticationStatus.Pending,
        };

        _storage.Setup(s => s.TryGetAsync(TestTenant.Matched, AuthReqId)).ReturnsAsync(authRequest);
        await _pollSchedule.SetNextPollAtAsync(PollKey, _currentTime, TimeSpan.FromMinutes(5));

        var result = await _handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.AuthorizationPending, error.Error);
    }

    [Fact]
    public async Task AuthenticatedRequest_PollMode_RemovesFromStorage()
    {
        var clientInfo = new ClientInfo(ClientId)
        {
            BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Poll,
        };
        var tokenRequest = new TokenRequest { AuthenticationRequestId = AuthReqId };

        var expectedGrant = new AuthorizedGrant(
            new AuthSession(UserId, "session_123", _currentTime, "backchannel"),
            new AuthorizationContext(ClientId, [Scopes.OpenId], null));

        var authRequest = new BackChannelAuthenticationRequest(expectedGrant, TimeProvider.System.GetUtcNow().AddMinutes(5))
        {
            Status = BackChannelAuthenticationStatus.Authenticated
        };

        _storage.Setup(s => s.TryGetAsync(TestTenant.Matched, AuthReqId)).ReturnsAsync(authRequest);
        _storage.Setup(s => s.TryRemoveAsync(TestTenant.Matched, AuthReqId)).ReturnsAsync(authRequest);

        var result = await _handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.NotNull(grant);
        _storage.Verify(s => s.TryRemoveAsync(TestTenant.Matched, AuthReqId), Times.Once);
    }

    // CIBA Core 1.0 section 10.1.1: the auth_req_id is single-use, so ping consumes the entry exactly like poll.
    [Fact]
    public async Task AuthenticatedRequest_PingMode_RemovesFromStorage()
    {
        var clientInfo = new ClientInfo(ClientId)
        {
            BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Ping,
        };
        var tokenRequest = new TokenRequest { AuthenticationRequestId = AuthReqId };

        var expectedGrant = new AuthorizedGrant(
            new AuthSession(UserId, "session_123", _currentTime, "backchannel"),
            new AuthorizationContext(ClientId, [Scopes.OpenId], null));

        var authRequest = new BackChannelAuthenticationRequest(expectedGrant, _currentTime.AddMinutes(5))
        {
            Status = BackChannelAuthenticationStatus.Authenticated
        };

        _storage.Setup(s => s.TryGetAsync(TestTenant.Matched, AuthReqId)).ReturnsAsync(authRequest);
        _storage.Setup(s => s.TryRemoveAsync(TestTenant.Matched, AuthReqId)).ReturnsAsync(authRequest);

        var result = await _handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.NotNull(grant);
        _storage.Verify(s => s.TryRemoveAsync(TestTenant.Matched, AuthReqId), Times.Once);
    }

    // CIBA Core 1.0 section 11: a push-mode client must not call the token endpoint with the CIBA grant.
    [Fact]
    public async Task AuthenticatedRequest_PushMode_ReturnsUnauthorizedClientError()
    {
        var clientInfo = new ClientInfo(ClientId)
        {
            BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Push,
        };
        var tokenRequest = new TokenRequest { AuthenticationRequestId = AuthReqId };

        var expectedGrant = new AuthorizedGrant(
            new AuthSession(UserId, "session_123", _currentTime, "backchannel"),
            new AuthorizationContext(ClientId, [Scopes.OpenId], null));

        var authRequest = new BackChannelAuthenticationRequest(expectedGrant, TimeProvider.System.GetUtcNow().AddMinutes(5))
        {
            Status = BackChannelAuthenticationStatus.Authenticated
        };

        _storage.Setup(s => s.TryGetAsync(TestTenant.Matched, AuthReqId)).ReturnsAsync(authRequest);

        var result = await _handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.UnauthorizedClient, error.Error);
        _storage.Verify(s => s.TryRemoveAsync(It.IsAny<TenantDefinition>(), It.IsAny<string>()), Times.Never);
    }

    // CIBA Core 1.0 section 10.1: the client MUST be authenticated at the token endpoint, so the "none" method
    // is refused before the lookup.
    [Theory]
    [InlineData(BackchannelTokenDeliveryModes.Poll)]
    [InlineData(BackchannelTokenDeliveryModes.Ping)]
    public async Task AuthorizeAsync_WithAPublicClient_ReturnsUnauthorizedClientBeforeTheLookup(string deliveryMode)
    {
        var tokenRequest = new TokenRequest { AuthenticationRequestId = AuthReqId };
        var clientInfo = new ClientInfo(ClientId)
        {
            BackChannelTokenDeliveryMode = deliveryMode,
            TokenEndpointAuthMethod = ClientAuthenticationMethods.None,
        };

        var result = await _handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.UnauthorizedClient, error.Error);
        _storage.Verify(s => s.TryGetAsync(It.IsAny<TenantDefinition>(), It.IsAny<string>()), Times.Never);
    }
}
