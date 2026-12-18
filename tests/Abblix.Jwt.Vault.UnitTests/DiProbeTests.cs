// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Jwt.ExternalKeys;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Abblix.Jwt.Vault.UnitTests;

// How many of each service a host ends up with, and whose registration wins, is silent at runtime when wrong.
public class DiProbeTests
{
    private static IServiceCollection Configure()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddJsonWebTokens();
        services.AddOptions();
        services.AddSingleton(TimeProvider.System);
        return services;
    }

    [Fact]
    public void CustodianIsSharedAcrossConsumers()
    {
        var services = Configure();
        services.AddVaultCustodian(options => options.Address = new Uri("https://vault.test:8200"));

        using var provider = services.BuildServiceProvider();

        // One custodian, however many services consume it. A per-consumer custodian would work in every test and
        // still be wrong in production: each copy carries its own credential and its own caches.
        Assert.Same(provider.GetRequiredService<IKeyCustodian>(), provider.GetRequiredService<IKeyCustodian>());
    }

    [Fact]
    public void CustodianAndKeyRingShareOneTransport()
    {
        var services = Configure();
        services.AddVaultCustodian(options => options.Address = new Uri("https://vault.test:8200"));

        services
            .AddKeyRing(new MintedKeys { KeyEncryptionKeyName = "oidc-kek" })
            .PersistRingToVaultKeyValue();

        // AddHttpClient appends, so a second wiring of the transport would stack a second token handler on every
        // request, and nothing at runtime would report it.
        Assert.Equal(1, services.Count(descriptor => descriptor.ServiceType == typeof(TokenHandler)));

        using var provider = services.BuildServiceProvider();
        Assert.NotNull(provider.GetRequiredService<IKeyCustodian>());
        Assert.NotNull(provider.GetRequiredService<IKeyRingStore>());
    }

    private sealed class HostCustodian : IKeyCustodian
    {
        public bool ServesKeyManagement(string algorithm) => true;

        public Task<byte[]> SignAsync(string keyId, string algorithm, byte[] data, CancellationToken cancellationToken) => throw new NotSupportedException();
        public Task<byte[]?> UnwrapKeyAsync(string keyId, string algorithm, JsonWebTokenHeader header, byte[] encryptedKey, CancellationToken cancellationToken) => throw new NotSupportedException();
        public Task<byte[]?> AgreeKeyAsync(string keyId, string algorithm, JsonWebKey ephemeralPublicKey, CancellationToken cancellationToken) => throw new NotSupportedException();
        public IAsyncEnumerable<KeyVersion> GetKeyVersionsAsync(string keyName, CancellationToken cancellationToken) => throw new NotSupportedException();
    }

    [Fact]
    public void HostPreRegistrationWins()
    {
        IKeyCustodian custodian = new HostCustodian();
        var services = Configure();
        services.AddSingleton(custodian);
        services.AddVaultCustodian(options => options.Address = new Uri("https://vault.test:8200"));

        using var provider = services.BuildServiceProvider();

        Assert.Same(custodian, provider.GetRequiredService<IKeyCustodian>());
    }
}
