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
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.BackChannelAuthentication;
using Abblix.Oidc.Server.Features.BackChannelAuthentication.AuthenticationNotifiers;
using Abblix.Oidc.Server.Features.BackChannelAuthentication.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.PairwiseIdentifiers;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Moq;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Xunit;
using Abblix.Oidc.Server.Features.MultiTenancy;

namespace Abblix.Oidc.Server.UnitTests.Features.BackChannelAuthentication;

public class AuthenticationCompletionRouterTests
{
    private const string AuthReqId = "auth_req_1";
    private const string RequestingClient = "requesting-client";
    private const string AnotherClient = "another-client";

    [Fact]
    public async Task CompleteAsync_RoutesByTheStoredClient_AndRefusesAGrantForAnother()
    {
        var storage = new Mock<IBackChannelRequestStorage>();
        storage.Setup(s => s.TryGetAsync(TestTenant.Matched, AuthReqId)).ReturnsAsync(RequestFor(RequestingClient));

        BackChannelAuthenticationRequest? written = null;
        storage
            .Setup(s => s.UpdateAsync(TestTenant.Matched, AuthReqId, It.IsAny<BackChannelAuthenticationRequest>(), It.IsAny<TimeSpan>()))
            .Callback((TenantDefinition _, string _, BackChannelAuthenticationRequest record, TimeSpan _) => written = record)
            .Returns(Task.CompletedTask);

        var clients = new Mock<IClientInfoProvider>();
        clients.Setup(c => c.FindClientAsync(TestTenant.Matched, RequestingClient)).ReturnsAsync(new ClientInfo(RequestingClient)
        {
            BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Poll,
        });

        var services = new ServiceCollection();
        services.AddKeyedSingleton<AuthenticationCompletionHandler>(
            BackchannelTokenDeliveryModes.Poll,
            new PollModeCompletionHandler(
                NullLogger<PollModeCompletionHandler>.Instance, TestFingerprints.Instance, storage.Object, Mock.Of<ISubjectTypeConverter>(),
                TimeProvider.System, null));

        var router = new AuthenticationCompletionRouter(
            NullLogger<AuthenticationCompletionRouter>.Instance,
            TestFingerprints.Instance,
            clients.Object,
            services.BuildServiceProvider(),
            storage.Object);

        await router.CompleteAsync(SingleIssuer.Tenant, AuthReqId, RequestFor(AnotherClient), TimeSpan.FromMinutes(5));

        Assert.NotNull(written);
        Assert.Equal(BackChannelAuthenticationStatus.Denied, written.Status);
        Assert.Equal(RequestingClient, written.AuthorizedGrant.Context.ClientId);
        clients.Verify(c => c.FindClientAsync(It.IsAny<TenantDefinition>(), AnotherClient), Times.Never);
    }

    [Fact]
    public async Task DenyAsync_RoutesByTheStoredClient()
    {
        var storage = new Mock<IBackChannelRequestStorage>();
        var stored = RequestFor(RequestingClient);
        storage.Setup(s => s.TryGetAsync(TestTenant.Matched, AuthReqId)).ReturnsAsync(stored);
        storage
            .Setup(s => s.UpdateAsync(TestTenant.Matched, AuthReqId, stored, It.IsAny<TimeSpan>()))
            .Returns(Task.CompletedTask);

        var router = RouterOver(storage, BackchannelTokenDeliveryModes.Poll);

        await router.DenyAsync(SingleIssuer.Tenant, AuthReqId, TimeSpan.FromMinutes(5));

        Assert.Equal(BackChannelAuthenticationStatus.Denied, stored.Status);
        storage.Verify(s => s.UpdateAsync(TestTenant.Matched, AuthReqId, stored, It.IsAny<TimeSpan>()), Times.Once);
    }

    [Fact]
    public async Task DenyAsync_WhenNothingIsStored_Refuses()
    {
        var storage = new Mock<IBackChannelRequestStorage>();
        storage.Setup(s => s.TryGetAsync(TestTenant.Matched, AuthReqId)).ReturnsAsync((BackChannelAuthenticationRequest?)null);

        await Assert.ThrowsAsync<InvalidOperationException>(
            () => RouterOver(storage, BackchannelTokenDeliveryModes.Poll).DenyAsync(SingleIssuer.Tenant, AuthReqId, TimeSpan.FromMinutes(5)));
    }

    // Ignoring it would leave the request pending while the host believed the refusal had gone through.
    [Fact]
    public async Task DenyAsync_WhenTheClientIsUnknown_Refuses()
    {
        var storage = new Mock<IBackChannelRequestStorage>();
        storage.Setup(s => s.TryGetAsync(TestTenant.Matched, AuthReqId)).ReturnsAsync(RequestFor(AnotherClient));

        await Assert.ThrowsAsync<InvalidOperationException>(
            () => RouterOver(storage, BackchannelTokenDeliveryModes.Poll).DenyAsync(SingleIssuer.Tenant, AuthReqId, TimeSpan.FromMinutes(5)));

        storage.Verify(
            s => s.UpdateAsync(It.IsAny<TenantDefinition>(), It.IsAny<string>(), It.IsAny<BackChannelAuthenticationRequest>(), It.IsAny<TimeSpan>()),
            Times.Never);
    }

    [Fact]
    public async Task CompleteAsync_WhenTheClientIsUnknown_Refuses()
    {
        var storage = new Mock<IBackChannelRequestStorage>();
        storage.Setup(s => s.TryGetAsync(TestTenant.Matched, AuthReqId)).ReturnsAsync(RequestFor(AnotherClient));

        await Assert.ThrowsAsync<InvalidOperationException>(
            () => RouterOver(storage, BackchannelTokenDeliveryModes.Poll)
                .CompleteAsync(SingleIssuer.Tenant, AuthReqId, RequestFor(AnotherClient), TimeSpan.FromMinutes(5)));
    }

    // Not-pending is checked first: registering the client would still leave nothing to answer.
    [Fact]
    public async Task CompleteAsync_WhenNothingIsStored_RefusesAsNotPendingBeforeLookingForTheClient()
    {
        var storage = new Mock<IBackChannelRequestStorage>();
        storage.Setup(s => s.TryGetAsync(TestTenant.Matched, AuthReqId)).ReturnsAsync((BackChannelAuthenticationRequest?)null);

        var refusal = await Assert.ThrowsAsync<InvalidOperationException>(
            () => RouterOver(storage, BackchannelTokenDeliveryModes.Poll)
                .CompleteAsync(SingleIssuer.Tenant, AuthReqId, RequestFor("typo-client"), TimeSpan.FromMinutes(5)));

        Assert.Contains("the stored record is not there", refusal.Message, StringComparison.Ordinal);
    }

    private static AuthenticationCompletionRouter RouterOver(Mock<IBackChannelRequestStorage> storage, string mode)
    {
        var clients = new Mock<IClientInfoProvider>();
        clients.Setup(c => c.FindClientAsync(TestTenant.Matched, RequestingClient)).ReturnsAsync(new ClientInfo(RequestingClient)
        {
            BackChannelTokenDeliveryMode = mode,
        });

        var services = new ServiceCollection();
        services.AddKeyedSingleton<AuthenticationCompletionHandler>(
            BackchannelTokenDeliveryModes.Poll,
            new PollModeCompletionHandler(
                NullLogger<PollModeCompletionHandler>.Instance, TestFingerprints.Instance, storage.Object, Mock.Of<ISubjectTypeConverter>(),
                TimeProvider.System, null));

        return new AuthenticationCompletionRouter(
            NullLogger<AuthenticationCompletionRouter>.Instance,
            TestFingerprints.Instance,
            clients.Object,
            services.BuildServiceProvider(),
            storage.Object);
    }

    private static DateTimeOffset StillPendingUntil => TimeProvider.System.GetUtcNow().AddHours(1);

    private static BackChannelAuthenticationRequest RequestFor(string clientId) =>
        new(
            new AuthorizedGrant(
                new AuthSession("user-1", "session-1", DateTimeOffset.UnixEpoch, "test"),
                new AuthorizationContext(clientId, [Scopes.OpenId], null)),
            StillPendingUntil);
}
