// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Microsoft.Extensions.Options;
using System;
using System.Linq;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Jwt.ExternalKeys;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Implementation;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Features;
using Abblix.Oidc.Server.Features.ExternalKeys;
using Microsoft.Extensions.DependencyInjection;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.ExternalKeys;

// The provider is chosen at resolve, not at registration, so the cases build the container in different orders
public class ExternalKeysWiringTests
{
    private static CustodianHeldKeys Keys => new() { SigningKeyName = "oidc-sign" };

    private static IServiceCollection AnOidcHost()
    {
        var services = new ServiceCollection();
        services.AddSingleton(Mock.Of<IKeyCustodian>(c => c.ServesKeyManagement(It.IsAny<string>())));
        services.AddLogging();
        services.AddOptions<OidcOptions>();
        services.AddSingleton(TimeProvider.System);
        services.AddSingleton(SingleIssuer.Catalog);
        services.AddJsonWebTokens();
        services.AddSingleton(SingleIssuer.Accessor);
        services.AddAuthServiceJwt();
        return services;
    }

    [Fact]
    public void CustodianHeldPlacementIsServedByTheExternalProvider()
    {
        var services = AnOidcHost();
        services.RequireKeyPlacement().UseKeysInCustodian(Keys);

        using var provider = services.BuildServiceProvider();

        Assert.IsType<ExternalKeysProvider>(provider.GetRequiredService<IAuthServiceKeysProvider>());
    }

    [Fact]
    public void MintingPlacementIsServedByTheMintedProvider()
    {
        var services = AnOidcHost();
        services.RequireKeyPlacement().UseKeysInProcess(new MintedKeys { KeyEncryptionKeyName = "oidc-kek" });
        services.AddSingleton(new Mock<IKeyRingStore>(MockBehavior.Loose).Object);

        using var provider = services.BuildServiceProvider();

        Assert.IsType<MintedKeysProvider>(provider.GetRequiredService<IAuthServiceKeysProvider>());
    }

    [Fact]
    public void PlacementChosenBeforeTheServerRegistration_IsStillServed()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton(Mock.Of<IKeyCustodian>(c => c.ServesKeyManagement(It.IsAny<string>())));
        services.AddOptions<OidcOptions>();
        services.AddSingleton(TimeProvider.System);
        services.AddSingleton(SingleIssuer.Catalog);
        services.AddJsonWebTokens();

        // The placement runs BEFORE the server's own registration. Reading the choice at resolve is what permits
        // that: nothing here has to be ordered against the placement call.
        services.RequireKeyPlacement().UseKeysInCustodian(Keys);
        services.AddSingleton(SingleIssuer.Accessor);
        services.AddAuthServiceJwt();

        using var provider = services.BuildServiceProvider();

        Assert.IsType<ExternalKeysProvider>(provider.GetRequiredService<IAuthServiceKeysProvider>());
    }

    [Fact]
    public void HostRegistrationStillWins_WhenItBringsItsOwnProvider()
    {
        var chosen = Mock.Of<IAuthServiceKeysProvider>();

        var services = new ServiceCollection();
        services.AddSingleton(Mock.Of<IKeyCustodian>(c => c.ServesKeyManagement(It.IsAny<string>())));
        services.AddSingleton(chosen);
        services.AddOptions<OidcOptions>();
        services.AddSingleton(TimeProvider.System);
        services.AddSingleton(SingleIssuer.Catalog);
        services.AddJsonWebTokens();
        services.AddSingleton(SingleIssuer.Accessor);
        services.AddAuthServiceJwt();
        services.RequireKeyPlacement().UseKeysInCustodian(Keys);

        using var provider = services.BuildServiceProvider();

        // A host layering its own provider over the placement's is the documented way to cache the key list.
        // Asserting Same, since anything wrapping the seam would pass "not the external one" yet silence it.
        Assert.Same(chosen, provider.GetRequiredService<IAuthServiceKeysProvider>());
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ConfiguredKeysAreRefused_WhenACustodianIsRegisteredAndNoPlacementChosen(bool signing)
    {
        var services = AnOidcHost();

        await using var provider = services.BuildServiceProvider();
        var keysProvider = provider.GetRequiredService<IAuthServiceKeysProvider>();

        Assert.IsType<OidcOptionsKeysProvider>(keysProvider);

        // Both roles, because both fail the same silent way: the host believes its private halves are in the
        // custodian and they are in a settings file, with nothing anywhere saying so.
        var error = await Assert.ThrowsAsync<InvalidOperationException>(
            async () => await (signing
                    ? keysProvider.GetSigningKeys(SingleIssuer.Tenant)
                    : keysProvider.GetEncryptionKeys(SingleIssuer.Tenant))
                .ToListAsync(TestContext.Current.CancellationToken));

        Assert.Contains(nameof(ExternalKeysServiceCollectionExtensions.UseKeysInCustodian), error.Message);
    }

    [Fact]
    public async Task ConfiguredKeysAreServed_WhenNoCustodianIsRegisteredAtAll()
    {
        var signingKey = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature);

        var services = new ServiceCollection();
        services.AddLogging();
        services.AddOptions<OidcOptions>();
        services.AddSingleton(TimeProvider.System);
        services.AddSingleton(SingleIssuer.Catalog);
        services.AddJsonWebTokens();
        services.AddAuthServiceJwt();

        await using var provider = services.BuildServiceProvider();
        var keysProvider = provider.GetRequiredService<IAuthServiceKeysProvider>();

        // The refusal is about a HALF-wired custodian, so a host that wired none must be unaffected
        // by it and simply served the keys it configured.
        var served = await keysProvider.GetSigningKeys(new TestIssuer { SigningKeys = [signingKey] }.ToTenant())
            .ToListAsync(TestContext.Current.CancellationToken);
        Assert.Equal(signingKey.KeyId, Assert.Single(served).KeyId);
    }

    // The key set is cached for the server's window; a window set on the key ring alone would let a warm cache meet
    // a key it has not seen
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void MintedKeysWaitTheWindowTheKeySetIsCachedFor(bool ringConfiguredByHost)
    {
        var window = TimeSpan.FromHours(24);
        var services = AnOidcHost();
        services.RequireKeyPlacement().UseKeysInProcess(new MintedKeys { KeyEncryptionKeyName = "oidc-kek" });
        services.AddSingleton(new Mock<IKeyRingStore>(MockBehavior.Loose).Object);
        services.Configure<OidcOptions>(options => options.KeyRolloverPropagation = window);
        if (ringConfiguredByHost)
            services.Configure<KeyRingOptions>(options => options.KeyRolloverPropagation = TimeSpan.FromMinutes(5));

        using var provider = services.BuildServiceProvider();

        Assert.Equal(window, provider.GetRequiredService<IOptions<KeyRingOptions>>().Value.KeyRolloverPropagation);
    }
}
