// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Collections;
using Abblix.DependencyInjection;
using Abblix.Jwt;
using Abblix.Oidc.Server.AspNetCore.MultiTenancy;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Issuer;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;


namespace Abblix.Oidc.Server.AspNetCore.UnitTests.MultiTenancy;

public partial class MultiTenancyRegistrationTests
{
    [Fact]
    public async Task TenantsChangedDefinition_ServesClientsItNowDeclares()
    {
        static TenantDefinition Acme(string clientId)
            => new() { Id = "acme", Issuer = new Uri(AcmeIssuer), Clients = [new ClientInfo(clientId)] };

        var services = new ServiceCollection();
        services.AddLogging();
        services.AddOptions<OidcOptions>();
        services.AddClientInformation();
        services.AddServerStorage().ServeTenants(_ => { });
        using var provider = services.BuildServiceProvider();
        var clients = provider.GetRequiredService<IClientInfoProvider>();

        EnterTenant(provider, Acme("before"));
        Assert.True((await clients.FindClientAsync(Entered(provider), "before")).TryGetSuccess(out _));

        EnterTenant(provider, Acme("after"));
        Assert.False((await clients.FindClientAsync(Entered(provider), "before")).TryGetSuccess(out _));
        Assert.True((await clients.FindClientAsync(Entered(provider), "after")).TryGetSuccess(out _));
    }

    // Kept through one reading that misses the tenant; a request still holding a released tenant builds it again.
    [Fact]
    public async Task WhatWasBuiltForATenant_IsLetGo_OnceTheTenantIsReleased()
    {
        var store = new ChangingTenantStore();
        using var provider = ServingFrom(store);
        var acme = await Served(provider, store, AcmeWithoutClients(), "1");
        EnterTenant(provider, acme);
        var local = provider.GetRequiredService<IIssuerLocal<object>>();
        var built = local.GetOrCreate(Entered(provider), null, () => new object());
        var catalog = provider.GetRequiredService<StoreTenantCatalog>();

        store.Tenants = [];
        await catalog.RefreshAsync(CancellationToken.None);
        Assert.Same(built, local.GetOrCreate(Entered(provider), null, () => new object()));

        ((FakeTimeProvider)provider.GetRequiredService<TimeProvider>()).Advance(new OidcOptions().RefreshTenantsEvery);
        await catalog.RefreshAsync(CancellationToken.None);
        Assert.NotSame(built, local.GetOrCreate(Entered(provider), null, () => new object()));
    }

    [Fact]
    public async Task TheManagerOfTheTenants_IsRegistered_AndNamesAMissingWriter()
    {
        using var provider = ServingFrom(new ChangingTenantStore());

        var manager = provider.GetRequiredService<ITenantManager>();

        var refusal = await Assert.ThrowsAsync<InvalidOperationException>(
            () => manager.CreateAsync(AcmeWithoutClients(), CancellationToken.None));
        Assert.Contains(nameof(ITenantStoreWriter), refusal.Message, StringComparison.Ordinal);
    }

    private sealed class ChangingTenantStore : ITenantStore
    {
        public IReadOnlyCollection<StoredTenant> Tenants { get; set; } = [];

        public Task<IReadOnlyCollection<StoredTenant>> ListAsync(CancellationToken cancellationToken)
            => Task.FromResult(Tenants);
    }

    private sealed class HostCatalog(StoreTenantCatalog inner) : ITenantCatalog
    {
        public TenantDefinition? Own { get; set; }

        public async ValueTask<TenantDefinition?> FindByIdAsync(string tenantId, CancellationToken cancellationToken)
            => Own ?? await inner.FindByIdAsync(tenantId, cancellationToken);

        public async ValueTask<TenantDefinition?> FindByAddressAsync(
            string host,
            string path,
            CancellationToken cancellationToken)
            => Own ?? await inner.FindByAddressAsync(host, path, cancellationToken);
    }

    private static ServiceProvider ServingFrom(ChangingTenantStore store, bool hostCatalog = false)
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddOptions<OidcOptions>();
        services.AddClientInformation();
        services.AddSingleton<ITenantStore>(store);
        services.AddSingleton<TimeProvider>(new FakeTimeProvider());
        if (hostCatalog)
        {
            services.AddSingleton<HostCatalog>();
            services.AddSingleton<ITenantCatalog>(serviceProvider => serviceProvider.GetRequiredService<HostCatalog>());
        }

        services.AddServerStorage().ServeTenants(_ => { });
        return services.BuildServiceProvider();
    }

    private static async Task<TenantDefinition> Served(
        IServiceProvider provider,
        ChangingTenantStore store,
        TenantDefinition tenant,
        string version)
    {
        store.Tenants = [new StoredTenant(tenant, version)];
        var catalog = provider.GetRequiredService<StoreTenantCatalog>();
        await catalog.RefreshAsync(CancellationToken.None);
        var served = await catalog.FindByIdAsync(tenant.Id, CancellationToken.None);
        Assert.NotNull(served);
        return served;
    }

    // Declares no clients at all, so it hands out the empty list every such definition shares
    private static TenantDefinition AcmeWithoutClients() => new() { Id = "acme", Issuer = new Uri(AcmeIssuer) };

    private static TenantDefinition AcmeWith(params string[] clientIds) => new()
    {
        Id = "acme",
        Issuer = new Uri(AcmeIssuer),
        Clients =
        [
            ..clientIds.Select(id => new ClientInfo(id) { TokenEndpointAuthMethod = ClientAuthenticationMethods.None }),
        ],
    };

    [Fact]
    public async Task RequestHoldingFormerDefinition_KeepsRegistrationMadeSince()
    {
        var store = new ChangingTenantStore();
        using var provider = ServingFrom(store);
        var clients = provider.GetRequiredService<IClientInfoProvider>();
        var manager = provider.GetRequiredService<IClientInfoManager>();

        var former = await Served(provider, store, AcmeWith("freed"), "1");
        EnterTenant(provider, former);
        Assert.True((await clients.FindClientAsync(Entered(provider), "freed")).TryGetSuccess(out _));

        var current = await Served(provider, store, AcmeWith(), "2");
        EnterTenant(provider, current);
        Assert.True(await manager.TryAddClientAsync(Entered(provider), new RegisteredClient(new ClientInfo("freed"), "token-id")));

        EnterTenant(provider, former);
        await clients.FindClientAsync(Entered(provider), "freed");

        EnterTenant(provider, current);
        Assert.NotNull(await manager.TryFindRegisteredClientAsync(Entered(provider), "freed"));
    }

    [Fact]
    public async Task RequestHoldingMiddleDefinition_IsAnsweredWithLatest()
    {
        var store = new ChangingTenantStore();
        using var provider = ServingFrom(store);
        var clients = provider.GetRequiredService<IClientInfoProvider>();

        EnterTenant(provider, await Served(provider, store, AcmeWith("first"), "1"));
        Assert.True((await clients.FindClientAsync(Entered(provider), "first")).TryGetSuccess(out _));
        var between = await Served(provider, store, AcmeWith("between"), "2");
        var last = await Served(provider, store, AcmeWith("last"), "3");
        EnterTenant(provider, last);
        Assert.True((await clients.FindClientAsync(Entered(provider), "last")).TryGetSuccess(out _));

        EnterTenant(provider, between);
        Assert.False((await clients.FindClientAsync(Entered(provider), "between")).TryGetSuccess(out _));

        EnterTenant(provider, last);
        Assert.True((await clients.FindClientAsync(Entered(provider), "last")).TryGetSuccess(out _));
        Assert.False((await clients.FindClientAsync(Entered(provider), "between")).TryGetSuccess(out _));
    }

    [Fact]
    public async Task TenantLeftWithoutClients_StopsServingThem()
    {
        var store = new ChangingTenantStore();
        using var provider = ServingFrom(store);
        var clients = provider.GetRequiredService<IClientInfoProvider>();

        EnterTenant(provider, await Served(provider, store, AcmeWithoutClients(), "1"));
        Assert.False((await clients.FindClientAsync(Entered(provider), "removed")).TryGetSuccess(out _));
        EnterTenant(provider, await Served(provider, store, AcmeWith("removed"), "2"));
        Assert.True((await clients.FindClientAsync(Entered(provider), "removed")).TryGetSuccess(out _));

        EnterTenant(provider, await Served(provider, store, AcmeWithoutClients(), "3"));
        Assert.False((await clients.FindClientAsync(Entered(provider), "removed")).TryGetSuccess(out _));
    }

    [Fact]
    public async Task DefinitionHandedBack_IsServedAgain()
    {
        var store = new ChangingTenantStore();
        using var provider = ServingFrom(store);
        var clients = provider.GetRequiredService<IClientInfoProvider>();
        var kept = AcmeWith("kept");

        EnterTenant(provider, await Served(provider, store, kept, "1"));
        Assert.True((await clients.FindClientAsync(Entered(provider), "kept")).TryGetSuccess(out _));
        EnterTenant(provider, await Served(provider, store, AcmeWith("replacing"), "2"));
        Assert.True((await clients.FindClientAsync(Entered(provider), "replacing")).TryGetSuccess(out _));

        EnterTenant(provider, await Served(provider, store, kept, "3"));
        Assert.True((await clients.FindClientAsync(Entered(provider), "kept")).TryGetSuccess(out _));
    }

    // Once armed, reading these clients blocks until released, holding the store mid-way through building them.
    private sealed class HeldClients(params ClientInfo[] clients) : IEnumerable<ClientInfo>
    {
        // How long a test waits for the other side of a held build before failing rather than hanging
        public static readonly TimeSpan Patience = TimeSpan.FromSeconds(10);

        public bool Armed { get; set; }
        public SemaphoreSlim Reached { get; } = new(0);
        public SemaphoreSlim Released { get; } = new(0);

        public IEnumerator<ClientInfo> GetEnumerator()
        {
            if (Armed)
            {
                Armed = false;
                Reached.Release();
                if (!Released.Wait(Patience))
                    throw new TimeoutException("The test never let the held build go on.");
            }

            return ((IEnumerable<ClientInfo>)clients).GetEnumerator();
        }

        IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();
    }

    [Fact]
    public async Task RegistrationDuringClientsBuild_IsJudgedByServedDefinition()
    {
        var store = new ChangingTenantStore();
        using var provider = ServingFrom(store);
        var clients = provider.GetRequiredService<IClientInfoProvider>();
        var manager = provider.GetRequiredService<IClientInfoManager>();

        var former = await Served(provider, store, AcmeWith(), "1");
        EnterTenant(provider, former);
        Assert.False((await clients.FindClientAsync(Entered(provider), "taken")).TryGetSuccess(out _));

        var held = new HeldClients(
            new ClientInfo("taken") { TokenEndpointAuthMethod = ClientAuthenticationMethods.None });
        var current = await Served(
            provider, store, new TenantDefinition { Id = "acme", Issuer = new Uri(AcmeIssuer), Clients = held }, "2");
        held.Armed = true;
        var building = Task.Run(async () =>
        {
            EnterTenant(provider, current);
            return await clients.FindClientAsync(Entered(provider), "taken");
        });
        Assert.True(await held.Reached.WaitAsync(HeldClients.Patience, TestContext.Current.CancellationToken));

        var registering = Task.Run(async () =>
        {
            EnterTenant(provider, former);
            return await manager.TryAddClientAsync(Entered(provider), new RegisteredClient(new ClientInfo("taken"), "token-id"));
        });
        Assert.False(await registering.WaitAsync(HeldClients.Patience, TestContext.Current.CancellationToken));
        held.Released.Release();

        Assert.True((await building).TryGetSuccess(out _));
    }

    [Fact]
    public async Task RegistrationFromFormerDefinition_IsJudgedByServedOne()
    {
        var store = new ChangingTenantStore();
        using var provider = ServingFrom(store);
        var clients = provider.GetRequiredService<IClientInfoProvider>();
        var manager = provider.GetRequiredService<IClientInfoManager>();

        var former = await Served(provider, store, AcmeWith(), "1");
        EnterTenant(provider, former);
        Assert.False((await clients.FindClientAsync(Entered(provider), "taken")).TryGetSuccess(out _));
        var current = await Served(provider, store, AcmeWith("taken"), "2");

        Assert.False(await manager.TryAddClientAsync(Entered(provider), new RegisteredClient(new ClientInfo("taken"), "token-id")));

        EnterTenant(provider, current);
        Assert.Null(await manager.TryFindRegisteredClientAsync(Entered(provider), "taken"));
    }

    [Fact]
    public async Task UpdateFromFormerDefinition_IsJudgedByServedOne()
    {
        var store = new ChangingTenantStore();
        using var provider = ServingFrom(store);
        var manager = provider.GetRequiredService<IClientInfoManager>();

        var former = await Served(provider, store, AcmeWith(), "1");
        EnterTenant(provider, former);
        var registration = new RegisteredClient(new ClientInfo("taken"), "token-id");
        Assert.True(await manager.TryAddClientAsync(Entered(provider), registration));
        await Served(provider, store, AcmeWith("taken"), "2");

        Assert.False(await manager.TryUpdateClientAsync(Entered(provider), 
            registration,
            new RegisteredClient(new ClientInfo("taken") { ClientName = "changed" }, "token-id")));
    }

    [Fact]
    public async Task BuildOfFormerDefinitionEndingLate_KeepsRegistrationMadeMeanwhile()
    {
        var store = new ChangingTenantStore();
        using var provider = ServingFrom(store);
        var clients = provider.GetRequiredService<IClientInfoProvider>();
        var manager = provider.GetRequiredService<IClientInfoManager>();

        EnterTenant(provider, await Served(provider, store, AcmeWith(), "1"));
        Assert.False((await clients.FindClientAsync(Entered(provider), "freed")).TryGetSuccess(out _));
        var held = new HeldClients(
            new ClientInfo("freed") { TokenEndpointAuthMethod = ClientAuthenticationMethods.None });
        var former = await Served(
            provider, store, new TenantDefinition { Id = "acme", Issuer = new Uri(AcmeIssuer), Clients = held }, "2");
        held.Armed = true;
        var building = Task.Run(async () =>
        {
            EnterTenant(provider, former);
            return await clients.FindClientAsync(Entered(provider), "other");
        });
        Assert.True(await held.Reached.WaitAsync(HeldClients.Patience, TestContext.Current.CancellationToken));

        var current = await Served(provider, store, AcmeWith(), "3");
        var registered = await Task.Run(async () =>
        {
            EnterTenant(provider, current);
            return await manager.TryAddClientAsync(Entered(provider), new RegisteredClient(new ClientInfo("freed"), "token-id"));
        });
        Assert.True(registered);
        held.Released.Release();
        await building.WaitAsync(HeldClients.Patience, TestContext.Current.CancellationToken);

        EnterTenant(provider, current);
        Assert.NotNull(await manager.TryFindRegisteredClientAsync(Entered(provider), "freed"));
    }

    [Fact]
    public async Task TenantDroppedBeforeBuild_ServesClientsOfLastDefinition()
    {
        var store = new ChangingTenantStore();
        using var provider = ServingFrom(store);
        var clients = provider.GetRequiredService<IClientInfoProvider>();

        EnterTenant(provider, await Served(provider, store, AcmeWith("removed"), "1"));
        Assert.True((await clients.FindClientAsync(Entered(provider), "removed")).TryGetSuccess(out _));
        var last = await Served(provider, store, AcmeWith(), "2");

        store.Tenants = [];
        await provider.GetRequiredService<StoreTenantCatalog>().RefreshAsync(CancellationToken.None);

        EnterTenant(provider, last);
        Assert.False((await clients.FindClientAsync(Entered(provider), "removed")).TryGetSuccess(out _));
    }

    [Fact]
    public async Task RequestHoldingReplacedDefinition_FindsConfiguredClientOverRegistration()
    {
        var store = new ChangingTenantStore();
        using var provider = ServingFrom(store);
        var clients = provider.GetRequiredService<IClientInfoProvider>();
        var manager = provider.GetRequiredService<IClientInfoManager>();

        EnterTenant(provider, await Served(provider, store, AcmeWith(), "1"));
        Assert.False((await clients.FindClientAsync(Entered(provider), "other")).TryGetSuccess(out _));
        Assert.True(await manager.TryAddClientAsync(Entered(provider), 
            new RegisteredClient(new ClientInfo("taken") { ClientName = "registrant" }, "token-id")));
        var replaced = await Served(provider, store, AcmeWith("taken"), "2");
        await Served(provider, store, AcmeWith("taken", "more"), "3");

        EnterTenant(provider, replaced);
        var found = await clients.FindClientAsync(Entered(provider), "taken");

        Assert.True(found.TryGetSuccess(out var client));
        Assert.NotEqual("registrant", client.ClientName);
    }

    [Fact]
    public async Task RequestBegunBeforeIdWasTaken_DoesNotFindRegistrationUnderIt()
    {
        var store = new ChangingTenantStore();
        using var provider = ServingFrom(store);
        var clients = provider.GetRequiredService<IClientInfoProvider>();
        var manager = provider.GetRequiredService<IClientInfoManager>();

        var former = await Served(provider, store, AcmeWith(), "1");
        EnterTenant(provider, former);
        Assert.False((await clients.FindClientAsync(Entered(provider), "other")).TryGetSuccess(out _));
        Assert.True(await manager.TryAddClientAsync(Entered(provider), 
            new RegisteredClient(new ClientInfo("taken") { ClientName = "registrant" }, "token-id")));
        await Served(provider, store, AcmeWith("taken"), "2");

        EnterTenant(provider, former);

        Assert.False((await clients.FindClientAsync(Entered(provider), "taken")).TryGetSuccess(out _));
        Assert.Null(await manager.TryFindRegisteredClientAsync(Entered(provider), "taken"));
    }

    // The definition in force decides, not the one the request holds.
    [Fact]
    public async Task RegistrationUnderIdOnlyHeldDefinitionConfigures_IsMadeAndKept()
    {
        var store = new ChangingTenantStore();
        using var provider = ServingFrom(store);
        var clients = provider.GetRequiredService<IClientInfoProvider>();
        var manager = provider.GetRequiredService<IClientInfoManager>();

        EnterTenant(provider, await Served(provider, store, AcmeWith(), "1"));
        Assert.False((await clients.FindClientAsync(Entered(provider), "other")).TryGetSuccess(out _));
        var held = await Served(provider, store, AcmeWith("freed"), "2");
        var current = await Served(provider, store, AcmeWith(), "3");

        EnterTenant(provider, held);
        Assert.True(await manager.TryAddClientAsync(Entered(provider), new RegisteredClient(new ClientInfo("freed"), "token-id")));

        EnterTenant(provider, current);
        Assert.NotNull(await manager.TryFindRegisteredClientAsync(Entered(provider), "freed"));
    }

    // The definition in force decides, not the one the request holds.
    [Fact]
    public async Task UpdateUnderIdOnlyHeldDefinitionConfigures_IsMadeAndKept()
    {
        var store = new ChangingTenantStore();
        using var provider = ServingFrom(store);
        var clients = provider.GetRequiredService<IClientInfoProvider>();
        var manager = provider.GetRequiredService<IClientInfoManager>();

        EnterTenant(provider, await Served(provider, store, AcmeWith(), "1"));
        Assert.False((await clients.FindClientAsync(Entered(provider), "other")).TryGetSuccess(out _));
        var registration = new RegisteredClient(new ClientInfo("freed"), "token-id");
        Assert.True(await manager.TryAddClientAsync(Entered(provider), registration));
        var held = await Served(provider, store, AcmeWith("freed"), "2");
        var current = await Served(provider, store, AcmeWith(), "3");

        var changed = new RegisteredClient(new ClientInfo("freed") { ClientName = "changed" }, "token-id");
        EnterTenant(provider, held);
        Assert.True(await manager.TryUpdateClientAsync(Entered(provider), registration, changed));

        EnterTenant(provider, current);
        Assert.Same(changed, await manager.TryFindRegisteredClientAsync(Entered(provider), "freed"));
    }

    // A refused or dropped tenant's registrations are judged by the last definition served, not the one held.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task RegistrationFromEarlierDefinitionWhileTenantUnserved_IsJudgedByLastServed(bool refused)
    {
        var store = new ChangingTenantStore();
        using var provider = ServingFrom(store);
        var catalog = provider.GetRequiredService<StoreTenantCatalog>();
        var clients = provider.GetRequiredService<IClientInfoProvider>();
        var manager = provider.GetRequiredService<IClientInfoManager>();

        var earlier = await Served(provider, store, AcmeWith(), "1");
        var last = await Served(provider, store, AcmeWith("taken"), "2");
        EnterTenant(provider, last);
        Assert.True((await clients.FindClientAsync(Entered(provider), "taken")).TryGetSuccess(out _));

        // Globex claims acme's issuer, so the checks refuse both
        store.Tenants = refused
            ?
            [
                new StoredTenant(last, "2"),
                new StoredTenant(new TenantDefinition { Id = "globex", Issuer = new Uri(AcmeIssuer) }, "1"),
            ]
            : [];
        await catalog.RefreshAsync(CancellationToken.None);
        Assert.Null(await catalog.FindByIdAsync("acme", CancellationToken.None));

        EnterTenant(provider, earlier);
        Assert.False(await manager.TryAddClientAsync(Entered(provider), new RegisteredClient(new ClientInfo("taken"), "token-id")));
    }

    [Fact]
    public async Task RegistrationWhileTenantRefused_UnderIdItsDefinitionConfigures_IsNotMade()
    {
        var store = new ChangingTenantStore();
        using var provider = ServingFrom(store);
        var catalog = provider.GetRequiredService<StoreTenantCatalog>();
        var manager = provider.GetRequiredService<IClientInfoManager>();

        var held = await Served(provider, store, AcmeWith("taken"), "1");

        // Globex claims acme's issuer, so the checks refuse both
        store.Tenants =
        [
            new StoredTenant(held, "1"),
            new StoredTenant(new TenantDefinition { Id = "globex", Issuer = new Uri(AcmeIssuer) }, "1"),
        ];
        await catalog.RefreshAsync(CancellationToken.None);
        Assert.Null(await catalog.FindByIdAsync("acme", CancellationToken.None));

        EnterTenant(provider, held);
        Assert.False(await manager.TryAddClientAsync(Entered(provider), new RegisteredClient(new ClientInfo("taken"), "token-id")));
    }

    [Fact]
    public async Task RefusedRollback_KeepsRegistrationMadeSince()
    {
        var store = new ChangingTenantStore();
        using var provider = ServingFrom(store);
        var catalog = provider.GetRequiredService<StoreTenantCatalog>();
        var clients = provider.GetRequiredService<IClientInfoProvider>();
        var manager = provider.GetRequiredService<IClientInfoManager>();

        var former = await Served(provider, store, AcmeWith("freed"), "1");
        EnterTenant(provider, former);
        Assert.True((await clients.FindClientAsync(Entered(provider), "freed")).TryGetSuccess(out _));
        var current = await Served(provider, store, AcmeWith(), "2");
        EnterTenant(provider, current);
        Assert.True(await manager.TryAddClientAsync(Entered(provider), new RegisteredClient(new ClientInfo("freed"), "token-id")));

        // Globex claims acme's issuer, so the checks refuse both
        store.Tenants =
        [
            new StoredTenant(former, "3"),
            new StoredTenant(new TenantDefinition { Id = "globex", Issuer = new Uri(AcmeIssuer) }, "1"),
        ];
        await catalog.RefreshAsync(CancellationToken.None);
        Assert.Null(await catalog.FindByIdAsync("acme", CancellationToken.None));

        EnterTenant(provider, former);
        await clients.FindClientAsync(Entered(provider), "freed");

        EnterTenant(provider, current);
        Assert.NotNull(await manager.TryFindRegisteredClientAsync(Entered(provider), "freed"));
    }

    [Fact]
    public async Task DroppedTenant_KeepsRegistrationMadeSince()
    {
        var store = new ChangingTenantStore();
        using var provider = ServingFrom(store);
        var clients = provider.GetRequiredService<IClientInfoProvider>();
        var manager = provider.GetRequiredService<IClientInfoManager>();

        var former = await Served(provider, store, AcmeWith("freed"), "1");
        EnterTenant(provider, former);
        Assert.True((await clients.FindClientAsync(Entered(provider), "freed")).TryGetSuccess(out _));
        var current = await Served(provider, store, AcmeWith(), "2");
        EnterTenant(provider, current);
        Assert.True(await manager.TryAddClientAsync(Entered(provider), new RegisteredClient(new ClientInfo("freed"), "token-id")));

        store.Tenants = [];
        await provider.GetRequiredService<StoreTenantCatalog>().RefreshAsync(CancellationToken.None);

        EnterTenant(provider, former);
        await clients.FindClientAsync(Entered(provider), "freed");

        EnterTenant(provider, current);
        Assert.NotNull(await manager.TryFindRegisteredClientAsync(Entered(provider), "freed"));
    }

    [Fact]
    public async Task TenantDroppedAfterBuild_KeepsRegistrationMadeSince()
    {
        var store = new ChangingTenantStore();
        using var provider = ServingFrom(store);
        var clients = provider.GetRequiredService<IClientInfoProvider>();
        var manager = provider.GetRequiredService<IClientInfoManager>();

        var former = await Served(provider, store, AcmeWith("freed"), "1");
        EnterTenant(provider, former);
        Assert.True((await clients.FindClientAsync(Entered(provider), "freed")).TryGetSuccess(out _));
        var current = await Served(provider, store, AcmeWith(), "2");
        EnterTenant(provider, current);
        Assert.False((await clients.FindClientAsync(Entered(provider), "freed")).TryGetSuccess(out _));
        Assert.True(await manager.TryAddClientAsync(Entered(provider), new RegisteredClient(new ClientInfo("freed"), "token-id")));

        store.Tenants = [];
        await provider.GetRequiredService<StoreTenantCatalog>().RefreshAsync(CancellationToken.None);

        EnterTenant(provider, former);
        await clients.FindClientAsync(Entered(provider), "freed");

        EnterTenant(provider, current);
        Assert.NotNull(await manager.TryFindRegisteredClientAsync(Entered(provider), "freed"));
    }

    [Fact]
    public async Task HostCatalogDefinition_IsServedItsClients()
    {
        var store = new ChangingTenantStore { Tenants = [new StoredTenant(AcmeWith("stored"), "1")] };
        using var provider = ServingFrom(store, hostCatalog: true);
        await provider.GetRequiredService<StoreTenantCatalog>().RefreshAsync(CancellationToken.None);
        var catalog = provider.GetRequiredService<HostCatalog>();
        var clients = provider.GetRequiredService<IClientInfoProvider>();

        EnterTenant(provider, await catalog.FindByIdAsync("acme", CancellationToken.None));
        Assert.True((await clients.FindClientAsync(Entered(provider), "stored")).TryGetSuccess(out _));

        catalog.Own = AcmeWith("own");
        EnterTenant(provider, await catalog.FindByIdAsync("acme", CancellationToken.None));
        Assert.True((await clients.FindClientAsync(Entered(provider), "own")).TryGetSuccess(out _));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void DefaultClientStore_FollowsTenants(bool clientsFirst)
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddJsonWebTokens();
        services.AddOptions<OidcOptions>();
        if (clientsFirst)
            services.AddClientInformation();
        services.AddServerStorage().ServeTenants(_ => { });
        if (!clientsFirst)
            services.AddClientInformation();
        using var provider = services.BuildServiceProvider();

        var finding = provider.GetRequiredService<IClientInfoProvider>();
        Assert.Same(finding, provider.GetRequiredService<IClientInfoManager>());
        Assert.Equal("ReloadableClientInfoStorage", finding.GetType().Name);
    }
}
