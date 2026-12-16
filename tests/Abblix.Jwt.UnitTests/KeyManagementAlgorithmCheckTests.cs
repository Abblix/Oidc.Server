// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using Abblix.Jwt.ExternalKeys;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Moq;
using Xunit;

namespace Abblix.Jwt.UnitTests;

// The served-algorithm case is the control: it shows the refusal is the algorithm's, not the custodian's.
public class KeyManagementAlgorithmCheckTests
{
    private const string Served = EncryptionAlgorithms.KeyManagement.RsaOaep256;
    private const string NotServed = EncryptionAlgorithms.KeyManagement.RsaOaep;

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AnEncryptionKeyUnderAnAlgorithmTheCustodianDoesNotServe_StopsTheHost(bool fromFactory)
    {
        var services = HostWithCustodian();
        var keys = KeysEncryptingUnder(NotServed);
        if (fromFactory)
            services.RequireKeyPlacement().UseKeysInCustodian(_ => keys);
        else
            services.RequireKeyPlacement().UseKeysInCustodian(keys);

        var error = await Assert.ThrowsAsync<OptionsValidationException>(() => StartAsync(services));

        Assert.Contains(NotServed, Assert.Single(error.Failures), StringComparison.Ordinal);
    }

    [Fact]
    public async Task KeysTheHostRegisteredItself_AreCheckedToo()
    {
        var services = HostWithCustodian();
        services.AddSingleton(KeysEncryptingUnder(NotServed));
        services.RequireKeyPlacement().UseKeysInCustodian();

        var error = await Assert.ThrowsAsync<OptionsValidationException>(() => StartAsync(services));

        Assert.Contains(NotServed, Assert.Single(error.Failures), StringComparison.Ordinal);
    }

    // An operator with several custodians must learn which one refused.
    [Fact]
    public async Task TheRefusal_NamesTheCustodian()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<IKeyCustodian, SigningOnlyCustodian>();
        services.AddJsonWebTokens();
        services.RequireKeyPlacement().UseKeysInCustodian(KeysEncryptingUnder(Served));

        var error = await Assert.ThrowsAsync<OptionsValidationException>(() => StartAsync(services));

        Assert.Contains(nameof(SigningOnlyCustodian), Assert.Single(error.Failures), StringComparison.Ordinal);
    }

    // The ring keeps the policy of its first registration, so a later one's algorithm is not checked.
    [Fact]
    public async Task ASecondRingRegistration_IsNotTheOneChecked()
    {
        var services = HostWithCustodian();
        services
            .RequireKeyPlacement()
            .UseKeysInProcess(new MintedKeys { KeyEncryptionKeyName = "kek", KeyWrapAlgorithm = Served })
            .Services.AddSingleton(Mock.Of<IKeyRingStore>());
        services.AddKeyRing(new MintedKeys { KeyEncryptionKeyName = "kek", KeyWrapAlgorithm = NotServed });

        Assert.Null(await Record.ExceptionAsync(() => StartAsync(services)));
    }

    [Fact]
    public async Task AnEncryptionKeyUnderAnAlgorithmTheCustodianServes_Starts()
    {
        var services = HostWithCustodian();
        services.RequireKeyPlacement().UseKeysInCustodian(KeysEncryptingUnder(Served));

        Assert.Null(await Record.ExceptionAsync(() => StartAsync(services)));
    }

    // With no encryption key named the algorithm has no effect, so a signing-only host starts.
    [Fact]
    public async Task AnAlgorithmWithNoEncryptionKey_Starts()
    {
        var services = HostWithCustodian();
        services.RequireKeyPlacement().UseKeysInCustodian(
            new CustodianHeldKeys { SigningKeyName = "sign", EncryptionAlgorithm = NotServed });

        Assert.Null(await Record.ExceptionAsync(() => StartAsync(services)));
    }

    [Theory]
    [InlineData(NotServed, false)]
    [InlineData(Served, true)]
    public async Task AKeyRingSealingUnderAnAlgorithm_StartsOnlyWhenTheCustodianServesIt(string keyWrap, bool starts)
    {
        var services = HostWithCustodian();
        services
            .RequireKeyPlacement()
            .UseKeysInProcess(new MintedKeys { KeyEncryptionKeyName = "kek", KeyWrapAlgorithm = keyWrap })
            .Services.AddSingleton(Mock.Of<IKeyRingStore>());

        if (starts)
        {
            await StartAsync(services);
            return;
        }

        var error = await Assert.ThrowsAsync<OptionsValidationException>(() => StartAsync(services));
        Assert.Contains(keyWrap, Assert.Single(error.Failures), StringComparison.Ordinal);
    }

    private static CustodianHeldKeys KeysEncryptingUnder(string algorithm) => new()
    {
        SigningKeyName = "sign",
        EncryptionKeyName = "encrypt",
        EncryptionAlgorithm = algorithm,
    };

    private static ServiceCollection HostWithCustodian()
    {
        var custodian = new Mock<IKeyCustodian>();
        custodian.Setup(c => c.ServesKeyManagement(It.IsAny<string>())).Returns<string>(algorithm => algorithm == Served);

        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton(custodian.Object);
        services.AddJsonWebTokens();
        return services;
    }

    private sealed class SigningOnlyCustodian : IKeyCustodian
    {
        public bool ServesKeyManagement(string algorithm) => false;

        public Task<byte[]> SignAsync(string keyId, string algorithm, byte[] data, CancellationToken cancellationToken)
            => throw new NotSupportedException();

        public Task<byte[]?> UnwrapKeyAsync(
            string keyId,
            string algorithm,
            JsonWebTokenHeader header,
            byte[] encryptedKey,
            CancellationToken cancellationToken)
            => Task.FromResult<byte[]?>(null);

        public Task<byte[]?> AgreeKeyAsync(
            string keyId,
            string algorithm,
            JsonWebKey ephemeralPublicKey,
            CancellationToken cancellationToken)
            => Task.FromResult<byte[]?>(null);

        public IAsyncEnumerable<KeyVersion> GetKeyVersionsAsync(string keyName, CancellationToken cancellationToken)
            => throw new NotSupportedException();
    }

    private static async Task StartAsync(IServiceCollection services)
    {
        await using var provider = services.BuildServiceProvider();
        await provider.GetRequiredService<IAsyncStartupValidator>().ValidateAsync(TestContext.Current.CancellationToken);
    }
}
