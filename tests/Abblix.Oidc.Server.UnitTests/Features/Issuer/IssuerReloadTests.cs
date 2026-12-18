// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Collections;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Abblix.Utils;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Issuer;
using Abblix.Oidc.Server.Features.ResourceIndicators;
using Abblix.Oidc.Server.Features.ScopeManagement;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Xunit;
using Abblix.Oidc.Server.Features.MultiTenancy;

namespace Abblix.Oidc.Server.UnitTests.Features.Issuer;

public class IssuerReloadTests
{
    private static readonly Uri Api = new("https://api.example.com");
    private static readonly Uri Files = new("https://files.example.com");

    [Fact]
    public void AResourceAReloadAdds_IsKnown()
    {
        var options = new ReloadableOptions(new TestIssuer { Resources = [new ResourceDefinition(Api)] });
        var resources = SingleIssuer.ResourceManager();
        Assert.False(resources.TryGet(options.CurrentValue.ToTenant(), Files, out _));

        options.Reload(new TestIssuer { Resources = [new ResourceDefinition(Api), new ResourceDefinition(Files)] });

        Assert.True(resources.TryGet(options.CurrentValue.ToTenant(), Files, out _));
    }

    [Fact]
    public void AScopeAReloadAdds_IsKnown()
    {
        var options = new ReloadableOptions(new TestIssuer());
        var scopes = SingleIssuer.ScopeManager();
        Assert.False(scopes.TryGet(options.CurrentValue.ToTenant(), "files:read", out _));

        options.Reload(new TestIssuer { Scopes = [new ScopeDefinition("files:read")] });

        Assert.True(scopes.TryGet(options.CurrentValue.ToTenant(), "files:read", out _));
    }

    [Fact]
    public async Task AReloadBringsTheClientsItConfigures_AndKeepsWhatRegistrationAdded()
    {
        var options = new ReloadableOptions(new TestIssuer { Clients = [new ClientInfo("configured")] });
        var clients = ClientsOf(options);
        Assert.True(await clients.TryAddClientAsync(Registration("registered")));

        options.Reload(new TestIssuer { Clients = [new ClientInfo("configured"), new ClientInfo("added")] });

        Assert.True((await clients.FindClientAsync("added")).TryGetSuccess(out _));
        Assert.True((await clients.FindClientAsync("configured")).TryGetSuccess(out _));
        Assert.True((await clients.FindClientAsync("registered")).TryGetSuccess(out _));
    }

    [Fact]
    public async Task AClientAReloadDrops_IsNoLongerKnown()
    {
        var options = new ReloadableOptions(new TestIssuer { Clients = [new ClientInfo("configured")] });
        var clients = ClientsOf(options);
        Assert.True((await clients.FindClientAsync("configured")).TryGetSuccess(out _));

        options.Reload(new TestIssuer());

        Assert.False((await clients.FindClientAsync("configured")).TryGetSuccess(out _));
    }

    private static ReloadedTenantClients ClientsOf(
        IOptionsMonitor<TestIssuer> options,
        ILogger<ReloadableClientInfoStorage>? logger = null) => new(
        new ReloadableClientInfoStorage(
            logger ?? NullLogger<ReloadableClientInfoStorage>.Instance,
            SingleIssuer.Catalog,
            SingleIssuer.LocalOf<Dictionary<string, ClientInfo>>(),
            new IssuerClientRegistrations(SingleIssuer.LocalOf<ConcurrentDictionary<string, RegisteredClient>>())),
        options);
    private static RegisteredClient Registration(string clientId, string? name = null, string tokenId = "jti-1")
        => new(new ClientInfo(clientId) { ClientName = name }, tokenId);

    // Otherwise a registrant who picked the id ahead of the administrator would take the configured client's place.
    [Fact]
    public async Task ARegistrationUnderAnIdAReloadConfigures_GivesWayToTheConfiguredClient()
    {
        var options = new ReloadableOptions(new TestIssuer());
        var clients = ClientsOf(options);
        Assert.True(await clients.TryAddClientAsync(Registration("partner-app", "registered")));

        options.Reload(new TestIssuer { Clients = [new ClientInfo("partner-app") { ClientName = "configured" }] });

        Assert.Equal("configured", (await clients.FindClientAsync("partner-app")).GetSuccess().ClientName);
    }

    // Dropped rather than hidden, so it does not come back once the settings let the id go.
    [Fact]
    public async Task ARegistrationUnderAnIdAReloadConfigures_IsDropped()
    {
        var options = new ReloadableOptions(new TestIssuer());
        var clients = ClientsOf(options);
        Assert.True(await clients.TryAddClientAsync(Registration("partner-app", "registered")));
        options.Reload(new TestIssuer { Clients = [new ClientInfo("partner-app") { ClientName = "configured" }] });
        Assert.Equal("configured", (await clients.FindClientAsync("partner-app")).GetSuccess().ClientName);

        options.Reload(new TestIssuer());

        Assert.False((await clients.FindClientAsync("partner-app")).TryGetSuccess(out _));
    }

    [Fact]
    public async Task ARegistrationAReloadDrops_IsLogged()
    {
        var logger = new CapturingLogger<ReloadableClientInfoStorage>();
        var options = new ReloadableOptions(new TestIssuer());
        var clients = ClientsOf(options, logger);
        Assert.True(await clients.TryAddClientAsync(Registration("partner-app")));

        options.Reload(new TestIssuer { Clients = [new ClientInfo("partner-app")] });
        await clients.FindClientAsync("partner-app");

        var entry = Assert.Single(logger.Entries);
        Assert.Equal(LogLevel.Warning, entry.Level);
        Assert.Equal(LogEvents.ClientInformation.ReloadableClientInfoStorage.RegistrationEvicted, entry.EventId.Id);
    }

    // Kept, it would have nothing to evict it, and would come back once the id leaves the settings.
    [Fact]
    public async Task AClientAddedUnderAConfiguredId_DoesNotComeBackWhenTheIdLeaves()
    {
        var options = new ReloadableOptions(new TestIssuer
        {
            Clients = [new ClientInfo("partner-app") { ClientName = "configured" }],
        });
        var logger = new CapturingLogger<ReloadableClientInfoStorage>();
        var clients = ClientsOf(options, logger);
        Assert.True((await clients.FindClientAsync("partner-app")).TryGetSuccess(out _));

        Assert.False(await clients.TryAddClientAsync(Registration("partner-app", "registered")));
        Assert.Equal(
            LogEvents.ClientInformation.ReloadableClientInfoStorage.RegistrationEvicted,
            Assert.Single(logger.Entries).EventId.Id);
        Assert.Equal("configured", (await clients.FindClientAsync("partner-app")).GetSuccess().ClientName);

        options.Reload(new TestIssuer());
        Assert.False((await clients.FindClientAsync("partner-app")).TryGetSuccess(out _));
    }

    [Fact]
    public async Task AnUpdateUnderAnIdAReloadConfigured_IsNotMade()
    {
        var options = new ReloadableOptions(new TestIssuer());
        var clients = ClientsOf(options);
        var registration = Registration("partner-app", "registered");
        Assert.True(await clients.TryAddClientAsync(registration));
        options.Reload(new TestIssuer
        {
            Clients = [new ClientInfo("partner-app") { ClientName = "configured" }],
        });

        Assert.False(await clients.TryUpdateClientAsync(registration, Registration("partner-app", "updated", "jti-2")));
        Assert.Equal("configured", (await clients.FindClientAsync("partner-app")).GetSuccess().ClientName);

        options.Reload(new TestIssuer());
        Assert.False((await clients.FindClientAsync("partner-app")).TryGetSuccess(out _));
    }

    [Fact]
    public async Task AConfiguredClient_IsNeitherAddedOverNorChangedNorRemoved()
    {
        var options = new ReloadableOptions(new TestIssuer
        {
            Clients = [new ClientInfo("app") { ClientName = "configured" }],
        });
        var clients = ClientsOf(options);

        Assert.False(await clients.TryAddClientAsync(Registration("app", "added")));

        Assert.Null(await clients.TryFindRegisteredClientAsync("app"));
        Assert.False(await clients.TryUpdateClientAsync(Registration("app"), Registration("app", "updated", "jti-2")));
        Assert.False(await clients.TryRemoveClientAsync(Registration("app")));
        Assert.Equal("configured", (await clients.FindClientAsync("app")).GetSuccess().ClientName);
    }

    [Fact]
    public async Task ARegistrationAfterAConfiguredClientLeaves_IsKept()
    {
        var options = new ReloadableOptions(new TestIssuer { Clients = [new ClientInfo("app")] });
        var clients = ClientsOf(options);
        Assert.True((await clients.FindClientAsync("app")).TryGetSuccess(out _));
        options.Reload(new TestIssuer());

        Assert.True(await clients.TryAddClientAsync(Registration("app", "registered")));

        Assert.Equal("registered", (await clients.FindClientAsync("app")).GetSuccess().ClientName);
    }

    [Fact]
    public async Task ARemovedRegistration_IsNoLongerKnown()
    {
        var clients = ClientsOf(new ReloadableOptions(new TestIssuer()));
        Assert.True(await clients.TryAddClientAsync(Registration("app")));

        Assert.True(await clients.TryRemoveClientAsync(Registration("app")));

        Assert.Null(await clients.TryFindRegisteredClientAsync("app"));
    }

    [Fact]
    public async Task AChangeDecidedOnARotatedRegistration_ChangesNothing()
    {
        var clients = ClientsOf(new ReloadableOptions(new TestIssuer()));
        var first = Registration("app", "first");
        Assert.True(await clients.TryAddClientAsync(first));
        var second = Registration("app", "second", "jti-2");

        Assert.True(await clients.TryUpdateClientAsync(first, second));
        Assert.False(await clients.TryUpdateClientAsync(first, Registration("app", "late", "jti-3")));
        Assert.False(await clients.TryRemoveClientAsync(first));

        var held = await clients.TryFindRegisteredClientAsync("app");
        Assert.Equal("second", held?.ClientInfo.ClientName);
        Assert.Equal("jti-2", held?.RegistrationAccessTokenId);
    }

    [Fact]
    public async Task AnUpdateAfterARemoval_DoesNotBringTheClientBack()
    {
        var clients = ClientsOf(new ReloadableOptions(new TestIssuer()));
        var registration = Registration("app");
        Assert.True(await clients.TryAddClientAsync(registration));
        Assert.True(await clients.TryRemoveClientAsync(registration));

        Assert.False(await clients.TryUpdateClientAsync(registration, Registration("app", "updated", "jti-2")));
        Assert.Null(await clients.TryFindRegisteredClientAsync("app"));
    }

    [Fact]
    public async Task TwoRegistrationsUnderOneId_KeepTheFirst()
    {
        var clients = ClientsOf(new ReloadableOptions(new TestIssuer()));

        Assert.True(await clients.TryAddClientAsync(Registration("app", "first")));
        Assert.False(await clients.TryAddClientAsync(Registration("app", "second")));

        Assert.Equal("first", (await clients.TryFindRegisteredClientAsync("app"))?.ClientInfo.ClientName);
    }

    [Fact]
    public async Task ARemovedRegistration_HidesNoClientAReloadConfigures()
    {
        var options = new ReloadableOptions(new TestIssuer());
        var clients = ClientsOf(options);
        Assert.True(await clients.TryAddClientAsync(Registration("app")));
        await clients.TryRemoveClientAsync(Registration("app"));

        options.Reload(new TestIssuer { Clients = [new ClientInfo("app")] });

        Assert.True((await clients.FindClientAsync("app")).TryGetSuccess(out _));
    }

    private sealed class ReloadableOptions(TestIssuer initial) : IOptionsMonitor<TestIssuer>
    {
        public TestIssuer CurrentValue { get; private set; } = initial;

        public void Reload(TestIssuer options) => CurrentValue = options;

        public TestIssuer Get(string? name) => CurrentValue;

        public IDisposable? OnChange(Action<TestIssuer, string?> listener) => null;
    }

    private sealed class CapturingLogger<T> : ILogger<T>
    {
        public List<(LogLevel Level, EventId EventId)> Entries { get; } = [];

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(
            LogLevel logLevel, EventId eventId, TState state, Exception? exception,
            Func<TState, Exception?, string> formatter)
            => Entries.Add((logLevel, eventId));
    }

    // Asks as a request of the tenant the settings describe at each call, so a reload changes the tenant.
    private sealed class ReloadedTenantClients(ReloadableClientInfoStorage store, IOptionsMonitor<TestIssuer> options)
    {
        private TenantDefinition Tenant => options.CurrentValue.ToTenant();

        public Task<Result<ClientInfo, ClientAbsence>> FindClientAsync(string clientId) => store.FindClientAsync(Tenant, clientId);

        public Task<bool> TryAddClientAsync(RegisteredClient client) => store.TryAddClientAsync(Tenant, client);

        public Task<RegisteredClient?> TryFindRegisteredClientAsync(string clientId)
            => store.TryFindRegisteredClientAsync(Tenant, clientId);

        public Task<bool> TryUpdateClientAsync(RegisteredClient current, RegisteredClient updated)
            => store.TryUpdateClientAsync(Tenant, current, updated);

        public Task<bool> TryRemoveClientAsync(RegisteredClient current) => store.TryRemoveClientAsync(Tenant, current);
    }
}
