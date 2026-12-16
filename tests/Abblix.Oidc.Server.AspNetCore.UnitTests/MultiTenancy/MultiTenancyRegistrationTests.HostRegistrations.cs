// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.AspNetCore.MultiTenancy;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Features;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Issuer;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Microsoft.Extensions.DependencyInjection;


namespace Abblix.Oidc.Server.AspNetCore.UnitTests.MultiTenancy;

public partial class MultiTenancyRegistrationTests
{
    private const string GlobexIssuer = "https://auth.example.com/tenants/globex";

    private static ServiceProvider ServingWithHostRegistrations(
        HostRegistrations? registrations,
        bool registeredFirst = false)
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddOptions<OidcOptions>();
        if (registrations != null && registeredFirst)
            services.AddSingleton<ITenantClientRegistrationStore>(registrations);
        services.AddClientInformation();
        if (registrations != null && !registeredFirst)
            services.AddSingleton<ITenantClientRegistrationStore>(registrations);
        services.AddServerStorage().ServeTenants(_ => { });
        return services.BuildServiceProvider();
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AHostStore_KeepsTheRegistrations_InWhicheverOrderItIsRegistered(bool registeredFirst)
    {
        var registrations = new HostRegistrations();
        using var provider = ServingWithHostRegistrations(registrations, registeredFirst);
        var manager = provider.GetRequiredService<IClientInfoManager>();

        EnterTenant(provider, Tenant("acme", "1"));
        Assert.True(await manager.TryAddClientAsync(Entered(provider), Registration("app")));
        Assert.Equal(("acme", "1", "APP"), Assert.Single(registrations.Held.Keys));
    }

    [Fact]
    public async Task AHostWithoutAStore_FindsNoneUnderTheContract_AndRegistrationsAreKept()
    {
        using var provider = ServingWithHostRegistrations(null);

        EnterTenant(provider, Tenant("acme", "1"));
        Assert.True(await provider.GetRequiredService<IClientInfoManager>().TryAddClientAsync(
            Entered(provider), Registration("app")));
        Assert.True((await provider.GetRequiredService<IClientInfoProvider>().FindClientAsync(
            Entered(provider), "app")).TryGetSuccess(out _));
        Assert.Null(provider.GetService<ITenantClientRegistrationStore>());
    }

    private static TenantDefinition Tenant(string id, string generation, params string[] configured) => new()
    {
        Id = id,
        Issuer = new Uri(id == "acme" ? AcmeIssuer : GlobexIssuer),
        Generation = generation,
        Clients = [..configured.Select(clientId => new ClientInfo(clientId) { ClientName = "configured" })],
    };

    private static RegisteredClient Registration(string clientId) => new(new ClientInfo(clientId), "jti");

    [Fact]
    public async Task ARegistration_IsKeptInTheHostsStoreUnderItsTenant_AndUnknownToAnother()
    {
        var registrations = new HostRegistrations();
        using var provider = ServingWithHostRegistrations(registrations);
        var manager = provider.GetRequiredService<IClientInfoManager>();
        var clients = provider.GetRequiredService<IClientInfoProvider>();

        EnterTenant(provider, Tenant("acme", "1"));
        Assert.True(await manager.TryAddClientAsync(Entered(provider), Registration("app")));
        Assert.Equal(("acme", "1", "APP"), Assert.Single(registrations.Held.Keys));
        Assert.True((await clients.FindClientAsync(Entered(provider), "app")).TryGetSuccess(out _));

        EnterTenant(provider, Tenant("globex", "1"));
        Assert.False((await clients.FindClientAsync(Entered(provider), "app")).TryGetSuccess(out _));
        Assert.Null(await manager.TryFindRegisteredClientAsync(Entered(provider), "app"));
    }

    // A host's store may compare ids regardless of case: a hit under another spelling is no hit.
    [Fact]
    public async Task ARegistrationTheHostsStoreAnswersUnderAnotherSpelling_IsNotFound()
    {
        var registrations = new HostRegistrations();
        using var provider = ServingWithHostRegistrations(registrations);
        var manager = provider.GetRequiredService<IClientInfoManager>();
        var clients = provider.GetRequiredService<IClientInfoProvider>();
        EnterTenant(provider, Tenant("acme", "1"));
        Assert.True(await manager.TryAddClientAsync(Entered(provider), Registration("app")));

        Assert.Equal(ClientAbsence.Unknown, (await clients.FindClientAsync(Entered(provider), "APP")).GetFailure());
        Assert.Null(await manager.TryFindRegisteredClientAsync(Entered(provider), "APP"));
        Assert.Single(registrations.Held);
        Assert.True((await clients.FindClientAsync(Entered(provider), "app")).TryGetSuccess(out _));
    }

    [Fact]
    public async Task ATenantCreatedAgain_FindsNoneOfTheEarlierCreationsRegistrations()
    {
        var registrations = new HostRegistrations();
        using var provider = ServingWithHostRegistrations(registrations);
        var clients = provider.GetRequiredService<IClientInfoProvider>();

        EnterTenant(provider, Tenant("acme", "1"));
        Assert.True(await provider.GetRequiredService<IClientInfoManager>().TryAddClientAsync(Entered(provider), Registration("app")));

        EnterTenant(provider, Tenant("acme", "2"));
        Assert.False((await clients.FindClientAsync(Entered(provider), "app")).TryGetSuccess(out _));
    }

    // The shadowed registration stays in the host's store until a request meets it.
    [Fact]
    public async Task AConfiguredClient_IsServedOverARegistration_WhichIsRemovedFromTheHostsStoreWhenMet()
    {
        var registrations = new HostRegistrations();
        using var provider = ServingWithHostRegistrations(registrations);
        var manager = provider.GetRequiredService<IClientInfoManager>();
        EnterTenant(provider, Tenant("acme", "1"));
        Assert.True(await manager.TryAddClientAsync(Entered(provider), Registration("app")));

        EnterTenant(provider, Tenant("acme", "1", "app"));
        Assert.Equal(
            "configured",
            (await provider.GetRequiredService<IClientInfoProvider>().FindClientAsync(Entered(provider), "app"))
                .GetSuccess().ClientName);
        Assert.Single(registrations.Held);

        Assert.Null(await manager.TryFindRegisteredClientAsync(Entered(provider), "app"));
        Assert.Empty(registrations.Held);
    }

    [Fact]
    public async Task AHostsStoreThatHangs_HoldsUpNoConfiguredClient()
    {
        var registrations = new HostRegistrations { Hanging = true };
        using var provider = ServingWithHostRegistrations(registrations);
        EnterTenant(provider, Tenant("acme", "1", "app"));

        var found = await provider.GetRequiredService<IClientInfoProvider>()
            .FindClientAsync(Entered(provider), "app")
            .WaitAsync(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);

        Assert.True(found.TryGetSuccess(out _));
    }

    [Fact]
    public async Task ARegistration_IsChangedAndRemovedInTheHostsStore()
    {
        var registrations = new HostRegistrations();
        using var provider = ServingWithHostRegistrations(registrations);
        var manager = provider.GetRequiredService<IClientInfoManager>();
        EnterTenant(provider, Tenant("acme", "1"));
        var registered = Registration("app");
        Assert.True(await manager.TryAddClientAsync(Entered(provider), registered));

        var updated = new RegisteredClient(new ClientInfo("app") { ClientName = "renamed" }, "jti-2");
        Assert.True(await manager.TryUpdateClientAsync(Entered(provider), registered, updated));
        Assert.Equal("renamed", Assert.Single(registrations.Held.Values).ClientInfo.ClientName);

        Assert.True(await manager.TryRemoveClientAsync(Entered(provider), updated));
        Assert.Empty(registrations.Held);
    }

    // The settings own the ids they configure.
    [Fact]
    public async Task ARegistrationUnderAConfiguredId_IsNotKeptInTheHostsStore()
    {
        var registrations = new HostRegistrations();
        using var provider = ServingWithHostRegistrations(registrations);
        EnterTenant(provider, Tenant("acme", "1", "app"));

        Assert.False(await provider.GetRequiredService<IClientInfoManager>().TryAddClientAsync(Entered(provider), Registration("app")));

        Assert.Empty(registrations.Held);
    }
}
