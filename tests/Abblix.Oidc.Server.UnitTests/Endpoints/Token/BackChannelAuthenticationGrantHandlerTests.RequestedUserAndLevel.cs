// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Threading;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Token.Grants;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.BackChannelAuthentication.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Abblix.Oidc.Server.Features.Storages;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Moq;
using Xunit;
using BackChannelAuthenticationRequest = Abblix.Oidc.Server.Features.BackChannelAuthentication.BackChannelAuthenticationRequest;
using BackChannelAuthenticationStatus = Abblix.Oidc.Server.Features.BackChannelAuthentication.BackChannelAuthenticationStatus;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Token;

public partial class BackChannelAuthenticationGrantHandlerTests
{
    // OpenID Connect Core 1.0 section 3.1.2.2: the server "MUST NOT reply with an ID Token or Access Token for a
    // different user". A host writing Authenticated into its own storage bypasses the completion router.
    [Fact]
    public async Task AuthorizeAsync_WhenAuthenticatedUserIsNotTheOneRequested_ReturnsAccessDenied()
    {
        var clientInfo = new ClientInfo(ClientId)
        {
            BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Poll,
        };
        var tokenRequest = new TokenRequest { AuthenticationRequestId = AuthReqId };

        var authRequest = new BackChannelAuthenticationRequest(
            new AuthorizedGrant(
                new AuthSession("somebody-else", "session_123", _currentTime, "backchannel"),
                new AuthorizationContext(ClientId, [Scopes.OpenId], null)),
            TimeProvider.System.GetUtcNow().AddMinutes(5))
        {
            Status = BackChannelAuthenticationStatus.Authenticated,
            RequestedSubjects = [UserId],
        };

        _storage.Setup(s => s.TryGetAsync(TestTenant.Matched, AuthReqId)).ReturnsAsync(authRequest);

        var result = await _handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.AccessDenied, error.Error);

        // The grant is not spent either: a refused poll must leave the request where it was.
        _storage.Verify(s => s.TryRemoveAsync(It.IsAny<TenantDefinition>(), It.IsAny<string>()), Times.Never);
    }

    // Control: a handler refusing every request that names a user would pass the refusal case alone.
    [Fact]
    public async Task AuthorizeAsync_WhenAuthenticatedUserIsTheOneRequested_ReturnsTheGrant()
    {
        var clientInfo = new ClientInfo(ClientId)
        {
            BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Poll,
        };
        var tokenRequest = new TokenRequest { AuthenticationRequestId = AuthReqId };

        var authRequest = new BackChannelAuthenticationRequest(
            new AuthorizedGrant(
                new AuthSession(UserId, "session_123", _currentTime, "backchannel"),
                new AuthorizationContext(ClientId, [Scopes.OpenId], null)),
            TimeProvider.System.GetUtcNow().AddMinutes(5))
        {
            Status = BackChannelAuthenticationStatus.Authenticated,
            RequestedSubjects = [UserId],
        };

        _storage.Setup(s => s.TryGetAsync(TestTenant.Matched, AuthReqId)).ReturnsAsync(authRequest);
        _storage.Setup(s => s.TryRemoveAsync(TestTenant.Matched, AuthReqId)).ReturnsAsync(authRequest);

        var result = await _handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.Equal(UserId, grant.AuthSession.Subject);
    }

    // OpenID Connect Core 1.0 section 5.5.1.1 fails an unmet essential acr. A host writing Authenticated into its
    // storage never passes through the completion path that judges it.
    [Theory]
    [InlineData(StrongLevel, true)]
    [InlineData(WeakLevel, false)]
    public async Task AuthorizeAsync_JudgesTheLevelAgainstAnEssentialAcr(string authenticatedLevel, bool redeemed)
    {
        var clientInfo = new ClientInfo(ClientId)
        {
            BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Poll,
        };
        var tokenRequest = new TokenRequest { AuthenticationRequestId = AuthReqId };

        var authRequest = RequestRequiringStrongLevel(authenticatedLevel);

        _storage.Setup(s => s.TryGetAsync(TestTenant.Matched, AuthReqId)).ReturnsAsync(authRequest);
        _storage.Setup(s => s.TryRemoveAsync(TestTenant.Matched, AuthReqId)).ReturnsAsync(authRequest);

        var result = await _handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        if (redeemed)
        {
            Assert.True(result.TryGetSuccess(out var grant));
            Assert.Equal(authenticatedLevel, grant.AuthSession.AuthContextClassRef);
        }
        else
        {
            Assert.True(result.TryGetFailure(out var error));
            Assert.Equal(ErrorCodes.AccessDenied, error.Error);
            _storage.Verify(s => s.TryRemoveAsync(It.IsAny<TenantDefinition>(), It.IsAny<string>()), Times.Never);
        }
    }

    // A host narrowing consent may replace the grant's context with one carrying no claims, so the level
    // recorded on the request is what is judged.
    [Fact]
    public async Task AuthorizeAsync_WhenTheGrantNoLongerCarriesTheRequirement_JudgesTheRecordedLevel()
    {
        var clientInfo = new ClientInfo(ClientId)
        {
            BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Poll,
        };
        var tokenRequest = new TokenRequest { AuthenticationRequestId = AuthReqId };

        var authRequest = new BackChannelAuthenticationRequest(
            new AuthorizedGrant(
                new AuthSession(UserId, "session_123", _currentTime, "backchannel") { AuthContextClassRef = WeakLevel },
                new AuthorizationContext(ClientId, [Scopes.OpenId], null)),
            TimeProvider.System.GetUtcNow().AddMinutes(5))
        {
            Status = BackChannelAuthenticationStatus.Authenticated,
            RequiredAuthContextClassRefs = [StrongLevel],
        };

        _storage.Setup(s => s.TryGetAsync(TestTenant.Matched, AuthReqId)).ReturnsAsync(authRequest);

        var result = await _handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.AccessDenied, error.Error);
        _storage.Verify(s => s.TryRemoveAsync(It.IsAny<TenantDefinition>(), It.IsAny<string>()), Times.Never);
    }

    private const string StrongLevel = "urn:example:acr:strong";
    private const string WeakLevel = "urn:example:acr:weak";

    private BackChannelAuthenticationRequest RequestRequiringStrongLevel(string authenticatedLevel) =>
        new(
            new AuthorizedGrant(
                new AuthSession(UserId, "session_123", _currentTime, "backchannel")
                {
                    AuthContextClassRef = authenticatedLevel,
                },
                new AuthorizationContext(ClientId, [Scopes.OpenId], new RequestedClaims
                {
                    IdToken = new()
                    {
                        [IanaClaimTypes.Acr] = new RequestedClaimDetails { Essential = true, Values = [StrongLevel] },
                    },
                })),
            TimeProvider.System.GetUtcNow().AddMinutes(5))
        {
            Status = BackChannelAuthenticationStatus.Authenticated,
        };

    // A long-polling wake-up hands the grant over on its own arm, so it is judged too.
    [Fact]
    public async Task LongPolling_WhenAuthenticatedUserIsNotTheOneRequested_ReturnsAccessDenied()
    {
        var storage = new Mock<IBackChannelRequestStorage>(MockBehavior.Strict);
        var timeProvider = new FakeTimeProvider(_currentTime);
        var statusNotifier = new Mock<IBackChannelLongPollingService>(MockBehavior.Strict);

        var options = Options.Create(new OidcOptions
        {
            BackChannelAuthentication = new BackChannelAuthenticationOptions
            {
                UseLongPolling = true,
                LongPollingTimeout = TimeSpan.FromSeconds(30),
            }
        });

        var handler = new SpendingGrantHandler(new BackChannelAuthenticationGrantHandler(
            storage.Object,
            NewPollSchedule(),
            new EntityStorageKeyFactory(),
            timeProvider,
            options,
            CreateMockServiceProvider(storage.Object),
            statusNotifier.Object));

        var clientInfo = new ClientInfo(ClientId)
        {
            BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Poll,
        };
        var tokenRequest = new TokenRequest { AuthenticationRequestId = AuthReqId };

        var pending = new BackChannelAuthenticationRequest(
            new AuthorizedGrant(
                new AuthSession(UserId, "session_123", _currentTime, "backchannel"),
                new AuthorizationContext(ClientId, [Scopes.OpenId], null)),
            TimeProvider.System.GetUtcNow().AddMinutes(5))
        {
            Status = BackChannelAuthenticationStatus.Pending,
            RequestedSubjects = [UserId],
        };

        var authenticatedAsSomebodyElse = new BackChannelAuthenticationRequest(
            new AuthorizedGrant(
                new AuthSession("somebody-else", "session_456", _currentTime, "backchannel"),
                new AuthorizationContext(ClientId, [Scopes.OpenId], null)),
            TimeProvider.System.GetUtcNow().AddMinutes(5))
        {
            Status = BackChannelAuthenticationStatus.Authenticated,
            RequestedSubjects = [UserId],
        };

        storage.SetupSequence(s => s.TryGetAsync(TestTenant.Matched, AuthReqId))
            .ReturnsAsync(pending)
            .ReturnsAsync(authenticatedAsSomebodyElse);

        storage
            .Setup(s => s.UpdateAsync(
                TestTenant.Matched,
                It.IsAny<string>(), It.IsAny<BackChannelAuthenticationRequest>(), It.IsAny<TimeSpan>()))
            .Returns(Task.CompletedTask);

        statusNotifier
            .Setup(n => n.WaitForStatusChangeAsync(
                AuthReqId, TimeSpan.FromSeconds(30), It.IsAny<CancellationToken>()))
            .ReturnsAsync(true);

        var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.AccessDenied, error.Error);

        // Refused before the request is consumed, so a client that polls again is told the same thing.
        storage.Verify(s => s.TryRemoveAsync(It.IsAny<TenantDefinition>(), It.IsAny<string>()), Times.Never);
    }
}
