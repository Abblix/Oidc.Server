// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Security.Cryptography;
using Abblix.DependencyInjection;
using Abblix.Jwt.ExternalKeys;
using Abblix.Jwt.Signing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Moq;
using Xunit;

namespace Abblix.Jwt.UnitTests;

// A host wiring a custodian needs only Abblix.Jwt, and this project references no other part of the library:
// a reference to the OIDC server added for an unrelated test would silently retire that guarantee.
public class KeyPlacementWiringTests
{
    private const string SigningKeyName = "sign";

    private static CustodianHeldKeys Keys => new() { SigningKeyName = SigningKeyName };

    private static IServiceCollection WithCustodian()
    {
        var services = new ServiceCollection();
        var custodian = new Mock<IKeyCustodian>(MockBehavior.Loose);
        custodian.Setup(c => c.ServesKeyManagement(It.IsAny<string>())).Returns(true);
        services.AddSingleton(custodian.Object);
        return services;
    }

    private static JsonWebKey PrivateBearingKey()
    {
        using var rsa = RSA.Create(2048);
        return new RsaJsonWebKey { KeyId = SigningKeyName }.Apply(rsa.ExportParameters(true));
    }

    private static JsonWebKey PublicOnlyKey()
    {
        using var rsa = RSA.Create(2048);
        return new RsaJsonWebKey { KeyId = SigningKeyName }.Apply(rsa.ExportParameters(false));
    }

    [Fact]
    public async Task StartupValidationPasses_WhenAJwtOnlyHostChoosesAPlacement()
    {
        var services = WithCustodian();
        services.AddJsonWebTokens();
        services.RequireKeyPlacement().UseKeysInCustodian(Keys);

        using var provider = services.BuildServiceProvider();

        await provider.GetRequiredService<IAsyncStartupValidator>()
            .ValidateAsync(TestContext.Current.CancellationToken);
    }

    [Fact]
    public async Task StartupValidationFails_WhenNoPlacementIsChosen()
    {
        var services = WithCustodian();
        services.AddJsonWebTokens();
        services.RequireKeyPlacement();

        using var provider = services.BuildServiceProvider();

        var error = await Assert.ThrowsAsync<OptionsValidationException>(
            () => provider.GetRequiredService<IAsyncStartupValidator>()
                .ValidateAsync(TestContext.Current.CancellationToken));

        // The message must name a call the host can actually write. Asserting a substring of a message is only
        // worth anything when the substring is the method name, which the compiler then keeps honest.
        Assert.Contains(
            nameof(ExternalKeysServiceCollectionExtensions.UseKeysInCustodian),
            Assert.Single(error.Failures));
    }

    [Theory]
    [InlineData(KeyPlacement.Custodian)]
    [InlineData(KeyPlacement.InProcess)]
    public async Task EachPlacementIsRecorded_AndSatisfiesTheGuard(KeyPlacement placement)
    {
        var services = WithCustodian();
        services.AddJsonWebTokens();

        if (placement == KeyPlacement.Custodian)
            services.RequireKeyPlacement().UseKeysInCustodian(Keys);
        else
            services
                .RequireKeyPlacement()
                .UseKeysInProcess(new MintedKeys { KeyEncryptionKeyName = "kek" })
                .Services.AddSingleton(Mock.Of<IKeyRingStore>());

        using var provider = services.BuildServiceProvider();

        // The recorded value, not merely "something was recorded": a consumer dispatches on it, so the two
        // placements must be distinguishable and this suite is where the enum's own name is held to the wiring.
        Assert.Equal(
            placement,
            provider.GetRequiredService<IOptions<KeyPlacementChoice>>().Value.ChosenPlacement);

        // And the positive branch of every startup validator both placements arm, which a refusal test cannot reach.
        await provider.GetRequiredService<IAsyncStartupValidator>()
            .ValidateAsync(TestContext.Current.CancellationToken);
    }

    [Fact]
    public void ExternalSignerOwnsAPublicOnlyKey_WhenThePlacementFollowsTheJwtRegistration()
    {
        var services = WithCustodian();
        services.AddJsonWebTokens();
        services.RequireKeyPlacement().UseKeysInCustodian(Keys);

        using var provider = services.BuildServiceProvider();

        // A public-only key is the signal that routes signing to the custodian, so the composed seam must own it.
        // The in-process signer alone would not, having no private material to sign with.
        Assert.True(provider.GetRequiredService<IDataSigner>().CanSign(PublicOnlyKey()));
    }

    [Fact]
    public void PlacementFailsFast_WhenItRunsBeforeTheJwtRegistration()
    {
        var services = WithCustodian();

        var error = Assert.Throws<InvalidOperationException>(
            () => services.RequireKeyPlacement().UseKeysInCustodian(Keys));

        Assert.Contains(nameof(ServiceCollectionExtensions.AddJsonWebTokens), error.Message);
    }

    [Fact]
    public void CompositionSurvivesALaterJwtRegistration()
    {
        var services = WithCustodian();
        services.AddJsonWebTokens();
        services.RequireKeyPlacement().UseKeysInCustodian(Keys);

        // Another registration may call AddJsonWebTokens after the placement. TryAddEnumerable does not see the
        // keyed composed family, so a second local backend would win the singular resolve.
        services.AddJsonWebTokens();

        using var provider = services.BuildServiceProvider();

        Assert.True(provider.GetRequiredService<IDataSigner>().CanSign(PublicOnlyKey()));
        Assert.IsType<CompositeSigner>(provider.GetRequiredService<IDataSigner>());
    }

    [Fact]
    public void APlacementWithNoCustodianIsRefused()
    {
        var services = new ServiceCollection();
        services.AddJsonWebTokens();

        // Recorded without a custodian, the choice passes startup validation and fails on the first key operation,
        // with a DI error naming neither this call nor the missing registration.
        var error = Assert.Throws<InvalidOperationException>(
            () => services.RequireKeyPlacement().UseKeysInCustodian(Keys));

        Assert.Contains(nameof(IKeyCustodian), error.Message);
    }

    [Theory]
    [InlineData(ServiceLifetime.Scoped)]
    [InlineData(ServiceLifetime.Transient)]
    public void ACustodianShorterLivedThanItsCallersIsRefused(ServiceLifetime lifetime)
    {
        var services = new ServiceCollection();
        services.AddJsonWebTokens();
        services.Add(new ServiceDescriptor(typeof(IKeyCustodian), typeof(StubCustodian), lifetime));

        // The backends reaching the custodian are singletons. ValidateScopes would catch the scoped case in
        // Development and nothing would catch either in Production, so the registration call refuses instead.
        var error = Assert.Throws<InvalidOperationException>(
            () => services.RequireKeyPlacement().UseKeysInCustodian(Keys));

        Assert.Contains(nameof(ServiceLifetime.Singleton), error.Message);
        Assert.Contains(lifetime.ToString(), error.Message);
    }

    [Fact]
    public void HostPreRegisteredCustodianWins()
    {
        var chosen = new StubCustodian();

        var services = new ServiceCollection();
        services.AddJsonWebTokens();
        services.AddSingleton<IKeyCustodian>(chosen);
        services.AddCustodian<DependentCustodian>().UseKeysInCustodian(Keys);

        using var provider = services.BuildServiceProvider();

        // The library never beats a host that already chose, which is what TryAdd in AddCustodian is for.
        Assert.Same(chosen, provider.GetRequiredService<IKeyCustodian>());
    }

    [Fact]
    public void AKeyedSignerOfTheHostIsNotTheSigningFamily()
    {
        var services = new ServiceCollection();

        // A keyed signer of the host's own is outside the signing family: read as a composition it aborts the JWT
        // registration, read as a member it withholds the local backend and nothing signs.
        services.AddKeyedSingleton<IDataSigner, HostSigner>("hsm");

        services.AddJsonWebTokens();

        using var provider = services.BuildServiceProvider();

        Assert.IsType<LocalKeySigner>(provider.GetRequiredService<IDataSigner>());
        Assert.IsType<HostSigner>(provider.GetRequiredKeyedService<IDataSigner>("hsm"));
    }

    [Fact]
    public void ALocalBackendJoinsAFamilyTheHostComposedItself()
    {
        var services = new ServiceCollection();
        var custodian = new Mock<IKeyCustodian>(MockBehavior.Loose);
        custodian.Setup(c => c.ServesKeyManagement(It.IsAny<string>())).Returns(true);
        services.AddSingleton(custodian.Object);

        // The local backend has to end up inside the host's composite: beside it, it wins the singular resolve,
        // and left out, nothing signs a key that carries its private half.
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IDataSigner, HostSigner>());
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IDataSigner, ExternalKeySigner>());
        services.Compose<IDataSigner, CompositeSigner>();

        services.AddJsonWebTokens();

        using var provider = services.BuildServiceProvider();
        var signer = provider.GetRequiredService<IDataSigner>();

        Assert.IsType<CompositeSigner>(signer);
        Assert.True(signer.CanSign(PublicOnlyKey()));
        Assert.True(signer.CanSign(PrivateBearingKey()));
    }

    [Fact]
    public async Task CustodianIsDiConstructed_WhenRegisteredByType()
    {
        var services = new ServiceCollection();
        services.AddJsonWebTokens();
        services.AddSingleton(TimeProvider.System);
        services.AddCustodian<DependentCustodian>().UseKeysInCustodian(Keys);

        // ValidateScopes, so this also asserts nothing on the placement's path captures a scope.
        using var provider = services.BuildServiceProvider(new ServiceProviderOptions { ValidateScopes = true });

        // The type overload lets a custodian depend on host services, so this one takes a dependency: a
        // parameterless stub could not show that the container built it.
        var custodian = Assert.IsType<DependentCustodian>(provider.GetRequiredService<IKeyCustodian>());
        Assert.Same(provider.GetRequiredService<TimeProvider>(), custodian.TimeProvider);

        await provider.GetRequiredService<IAsyncStartupValidator>()
            .ValidateAsync(TestContext.Current.CancellationToken);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void TheChosenKeysAreResolvable_SoAHostCanPublishThemItself(bool fromFactory)
    {
        var services = WithCustodian();
        services.AddJsonWebTokens();

        var builder = services.RequireKeyPlacement();

        // The factory overload relies on ServiceDescriptor.Singleton resolving to its factory overload; the instance
        // one would register the delegate itself and leave CustodianHeldKeys unresolved.
        if (fromFactory)
            builder.UseKeysInCustodian(_ => Keys);
        else
            builder.UseKeysInCustodian(Keys);

        using var provider = services.BuildServiceProvider();

        // A JWT-only host learns the named keys from this registration alone.
        Assert.Equal(SigningKeyName, provider.GetRequiredService<CustodianHeldKeys>().SigningKeyName);
    }

    // A host naming its keys per issuer names none here, so no selection may stand for every issuer.
    [Fact]
    public async Task ThePlacementChosenWithoutNames_LeavesNoSelection()
    {
        var services = WithCustodian();
        services.AddJsonWebTokens();
        services.RequireKeyPlacement().UseKeysInCustodian();

        using var provider = services.BuildServiceProvider();

        await provider.GetRequiredService<IAsyncStartupValidator>().ValidateAsync(TestContext.Current.CancellationToken);
        Assert.Equal(KeyPlacement.Custodian, provider.GetRequiredService<IOptions<KeyPlacementChoice>>().Value.ChosenPlacement);
        Assert.Null(provider.GetService<CustodianHeldKeys>());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task MintingPlacementRefusesWithoutAStore_BecauseAnUnsharedRingFailsOnFirstUse(
        bool validateOnBuild)
    {
        var services = WithCustodian();
        services.AddLogging();
        services.AddJsonWebTokens();
        services.RequireKeyPlacement().UseKeysInProcess(new MintedKeys { KeyEncryptionKeyName = "kek" });

        // A host in Development validates the container as it is built, and the refusal still has to be ours
        using var provider = services.BuildServiceProvider(
            new ServiceProviderOptions { ValidateOnBuild = validateOnBuild });

        var error = await Assert.ThrowsAsync<OptionsValidationException>(
            () => provider.GetRequiredService<IAsyncStartupValidator>()
                .ValidateAsync(TestContext.Current.CancellationToken));

        Assert.Contains(nameof(IKeyRingStore), Assert.Single(error.Failures));
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(true, true)]
    public async Task AKeyRingRegisteredByItself_IsRefusedAtStartup_OnlyWithoutAStore(
        bool validateOnBuild,
        bool withStore)
    {
        var services = WithCustodian();
        services.AddLogging();
        services.AddJsonWebTokens();
        if (withStore)
            services.AddSingleton(new Mock<IKeyRingStore>().Object);
        services.AddKeyRing(new MintedKeys { KeyEncryptionKeyName = "kek" });

        using var provider = services.BuildServiceProvider(
            new ServiceProviderOptions { ValidateOnBuild = validateOnBuild });
        var validation = provider.GetRequiredService<IAsyncStartupValidator>()
            .ValidateAsync(TestContext.Current.CancellationToken);

        if (withStore)
        {
            await validation;
            return;
        }

        var error = await Assert.ThrowsAsync<OptionsValidationException>(() => validation);
        Assert.Equal(typeof(KeyRingOptions), error.OptionsType);
    }

    private sealed class DependentCustodian(TimeProvider timeProvider) : StubCustodian
    {
        public TimeProvider TimeProvider { get; } = timeProvider;
    }

    private sealed class HostSigner : IDataSigner
    {
        public bool CanSign(JsonWebKey key) => false;

        public Task<byte[]> SignAsync(
            JsonWebKey key, string algorithm, byte[] data, CancellationToken cancellationToken)
            => throw new NotSupportedException();
    }

    private class StubCustodian : IKeyCustodian
    {
        public bool ServesKeyManagement(string algorithm) => true;

        public Task<byte[]> SignAsync(
            string keyId, string algorithm, byte[] data, CancellationToken cancellationToken)
            => throw new NotSupportedException();

        public Task<byte[]?> UnwrapKeyAsync(
            string keyId,
            string algorithm,
            JsonWebTokenHeader header,
            byte[] encryptedKey,
            CancellationToken cancellationToken)
            => throw new NotSupportedException();

        public Task<byte[]?> AgreeKeyAsync(
            string keyId, string algorithm, JsonWebKey ephemeralPublicKey, CancellationToken cancellationToken)
            => throw new NotSupportedException();

        public IAsyncEnumerable<KeyVersion> GetKeyVersionsAsync(
            string keyName, CancellationToken cancellationToken)
            => throw new NotSupportedException();
    }
}
