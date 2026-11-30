// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Jwt.ExternalKeys;
using Abblix.Oidc.Server.Features.ExternalKeys;
using Abblix.Oidc.Server.Features.Issuer;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.ExternalKeys;

/// <summary>
/// Verifies that <see cref="ExternalKeysProvider"/> publishes every version of a custodian key public-only,
/// stamps the configured use and algorithm while keeping each version's kid, and orders the set produce-first:
/// the active version (newest past the server's key-rollover propagation window) leads, a freshly rotated version
/// trails as announced-but-not-yet-signing, and a single non-rotating key is served as-is.
/// </summary>
public class ExternalKeysProviderTests
{
    [Fact]
    public async Task GetSigningKeys_StampsConfiguredAlgorithm_OnAnRsaKey()
    {
        using var rsa = RSA.Create(2048);
        var custodian = CustodianWith("sign-key", BareVersion(new RsaJsonWebKey().Apply(rsa.ExportParameters(false))));
        var (provider, tenant) = Provider(custodian, TimeProvider.System, TimeSpan.FromHours(1),
            signingKeyName: "sign-key", signingAlgorithm: SigningAlgorithms.PS256);

        var key = await SingleAsync(provider.GetSigningKeys(tenant), TestContext.Current.CancellationToken);

        Assert.IsType<RsaJsonWebKey>(key);
        Assert.Equal("sign-key", key.KeyId);
        Assert.Equal(PublicKeyUsages.Signature, key.Usage);
        Assert.Equal(SigningAlgorithms.PS256, key.Algorithm);
        Assert.True(key.HasPublicKey);
        Assert.False(key.HasPrivateKey);
    }

    [Fact]
    public async Task GetSigningKeys_StampsConfiguredAlgorithm_OnAnEcKey()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var custodian = CustodianWith(
            "sign-key", BareVersion(new EllipticCurveJsonWebKey().Apply(ecdsa.ExportParameters(false))));
        var (provider, tenant) = Provider(custodian, TimeProvider.System, TimeSpan.FromHours(1),
            signingKeyName: "sign-key", signingAlgorithm: SigningAlgorithms.ES256);

        var key = await SingleAsync(provider.GetSigningKeys(tenant), TestContext.Current.CancellationToken);

        // The provider keeps the custodian's key type; an EC key is published as an EC JWK.
        Assert.IsType<EllipticCurveJsonWebKey>(key);
        Assert.Equal("sign-key", key.KeyId);
        Assert.Equal(PublicKeyUsages.Signature, key.Usage);
        Assert.Equal(SigningAlgorithms.ES256, key.Algorithm);
        Assert.False(key.HasPrivateKey);
    }

    [Fact]
    public async Task GetEncryptionKeys_StampsConfiguredAlgorithm()
    {
        using var rsa = RSA.Create(2048);
        var custodian = CustodianWith("enc-key", BareVersion(new RsaJsonWebKey().Apply(rsa.ExportParameters(false))));
        var (provider, tenant) = Provider(custodian, TimeProvider.System, TimeSpan.FromHours(1),
            encryptionKeyName: "enc-key", encryptionAlgorithm: EncryptionAlgorithms.KeyManagement.RsaOaep);

        var key = await SingleAsync(provider.GetEncryptionKeys(tenant), TestContext.Current.CancellationToken);

        Assert.Equal("enc-key", key.KeyId);
        Assert.Equal(PublicKeyUsages.Encryption, key.Usage);
        Assert.Equal(EncryptionAlgorithms.KeyManagement.RsaOaep, key.Algorithm);
        Assert.False(key.HasPrivateKey);
    }

    [Fact]
    public async Task GetEncryptionKeys_PublishesNothing_WhenNoEncryptionKeyIsNamed()
    {
        var custodian = new Mock<IKeyCustodian>(MockBehavior.Strict);
        var (provider, tenant) = Provider(custodian.Object, TimeProvider.System, TimeSpan.FromHours(1),
            encryptionKeyName: null);

        var keys = await ToListAsync(provider.GetEncryptionKeys(tenant), TestContext.Current.CancellationToken);

        // A signing-only deployment holds no encryption key, so a guessed name would fail against the custodian.
        // The strict mock proves the provider does not ask for one.
        Assert.Empty(keys);
    }

    [Fact]
    public async Task GetSigningKeys_PublishesEveryVersion_KeepingEachVersionsKid()
    {
        var now = new DateTimeOffset(2026, 7, 16, 12, 0, 0, TimeSpan.Zero);
        var custodian = CustodianWith(
            "sign-key",
            VersionAt("v1", now - TimeSpan.FromDays(2)),
            VersionAt("v2", now - TimeSpan.FromHours(1)));
        var (provider, tenant) = Provider(custodian, TimeAt(now), TimeSpan.FromMinutes(30), signingKeyName: "sign-key");

        var keys = await ToListAsync(provider.GetSigningKeys(tenant), TestContext.Current.CancellationToken);

        // Both versions are published, each carrying the custodian-assigned kid (not the configured key name).
        Assert.Equal(new[] { "v1", "v2" }, keys.Select(k => k.KeyId).OrderBy(k => k));
        Assert.All(keys, k => Assert.False(k.HasPrivateKey));
    }

    [Fact]
    public async Task GetSigningKeys_ActiveIsNewestPastPropagation_FreshVersionTrailsAsPending()
    {
        var now = new DateTimeOffset(2026, 7, 16, 12, 0, 0, TimeSpan.Zero);
        var propagation = TimeSpan.FromMinutes(30);

        var old = VersionAt("v1", now - TimeSpan.FromDays(2));       // long past propagation
        var active = VersionAt("v2", now - TimeSpan.FromHours(1));   // past propagation, newest such
        var fresh = VersionAt("v3", now - TimeSpan.FromMinutes(5));  // within the 30-minute window, still pending

        // Custodian enumeration order is irrelevant; the provider imposes the produce-first order.
        var custodian = CustodianWith("sign-key", fresh, active, old);
        var (provider, tenant) = Provider(custodian, TimeAt(now), propagation, signingKeyName: "sign-key");

        var keys = await ToListAsync(provider.GetSigningKeys(tenant), TestContext.Current.CancellationToken);

        Assert.Equal(3, keys.Count); // every version is published for verification and rotation overlap
        Assert.Equal("v2", keys[0].KeyId); // the produce role signs with the newest version PAST propagation
        Assert.Contains(keys, k => k.KeyId == "v3"); // the still-propagating version is announced, never leads
    }

    /// <summary>
    /// Versions created at one instant lead in one order before and after they clear the window, so the signing
    /// version does not change when they do.
    /// </summary>
    [Fact]
    public async Task GetSigningKeys_VersionsCreatedAtOneInstant_LeadWithTheSameOneBeforeAndAfterTheWindow()
    {
        var ct = TestContext.Current.CancellationToken;
        var time = new FakeTimeProvider(new DateTimeOffset(2026, 7, 16, 12, 0, 0, TimeSpan.Zero));
        var propagation = TimeSpan.FromHours(1);
        var custodian = CustodianWith(
            "sign-key", VersionAt("v1", time.GetUtcNow()), VersionAt("v2", time.GetUtcNow()));
        var (provider, tenant) = Provider(custodian, time, propagation);

        var before = (await ToListAsync(provider.GetSigningKeys(tenant), ct))[0].KeyId;
        time.Advance(propagation);

        Assert.Equal(before, (await ToListAsync(provider.GetSigningKeys(tenant), ct))[0].KeyId);
    }

    /// <summary>
    /// A version created while the first one is still within the window does not sign while a client may hold the
    /// key set published before it: the first version signs until the new one has been published for the window.
    /// </summary>
    [Fact]
    public async Task GetSigningKeys_SecondVersionWithinTheFirstOnesWindow_SignsOnlyAfterItsOwn()
    {
        var ct = TestContext.Current.CancellationToken;
        var time = new FakeTimeProvider(new DateTimeOffset(2026, 7, 16, 12, 0, 0, TimeSpan.Zero));
        var propagation = TimeSpan.FromHours(1);
        var versions = new List<KeyVersion> { VersionAt("v1", time.GetUtcNow()) };
        var custodian = new Mock<IKeyCustodian>();
        custodian.Setup(c => c.GetKeyVersionsAsync("sign-key", It.IsAny<CancellationToken>()))
            .Returns(() => versions.ToAsyncEnumerable());
        var (provider, tenant) = Provider(custodian.Object, time, propagation);

        // A client fetches the key set just before the second version is created, and may hold it for the window
        time.Advance(TimeSpan.FromMinutes(5));
        var held = (await ToListAsync(provider.GetSigningKeys(tenant), ct)).Select(key => key.KeyId).ToArray();
        versions.Add(VersionAt("v2", time.GetUtcNow()));

        Assert.Contains((await ToListAsync(provider.GetSigningKeys(tenant), ct))[0].KeyId, held);

        time.Advance(propagation - TimeSpan.FromSeconds(1));
        Assert.Contains((await ToListAsync(provider.GetSigningKeys(tenant), ct))[0].KeyId, held);

        time.Advance(TimeSpan.FromSeconds(1));
        Assert.Equal("v2", (await ToListAsync(provider.GetSigningKeys(tenant), ct))[0].KeyId);
    }

    private static (ExternalKeysProvider Provider, TenantDefinition Tenant) Provider(
        IKeyCustodian custodian,
        TimeProvider timeProvider,
        TimeSpan propagation,
        string signingKeyName = "sign-key",
        string signingAlgorithm = SigningAlgorithms.RS256,
        string? encryptionKeyName = "enc-key",
        string encryptionAlgorithm = EncryptionAlgorithms.KeyManagement.RsaOaep256)
    {
        var keys = new CustodianHeldKeys
        {
            SigningKeyName = signingKeyName,
            SigningAlgorithm = signingAlgorithm,
            EncryptionKeyName = encryptionKeyName,
            EncryptionAlgorithm = encryptionAlgorithm,
        };
        var options = Options.Create(new OidcOptions { KeyRolloverPropagation = propagation });
        var provider = new ExternalKeysProvider(
            NullLogger<ExternalKeysProvider>.Instance,
            custodian,
            SingleIssuer.Catalog,
            options,
            timeProvider);
        return (provider, new TestIssuer { CustodianKeys = keys }.ToTenant());
    }


    [Fact]
    public async Task ThePublishedSetSurvivesAnOutageOnceItHasBeenRead()
    {
        // The published set is what relying parties verify already-issued tokens against, so an outage that
        // empties it stops them validating tokens that are perfectly good. A version cannot appear while the
        // custodian is down either, because nothing can sign with it, so the previous set is not merely the
        // best available answer - it is the right one.
        using var rsa = RSA.Create(2048);
        var version = BareVersion(new RsaJsonWebKey().Apply(rsa.ExportParameters(false)));
        var custodian = new Mock<IKeyCustodian>();
        var sealedUp = false;
        custodian
            .Setup(c => c.GetKeyVersionsAsync("sign-key", It.IsAny<CancellationToken>()))
            .Returns(() => sealedUp
                ? Throwing()
                : new[] { version }.ToAsyncEnumerable());

        var (provider, tenant) = Provider(custodian.Object, TimeProvider.System, TimeSpan.FromHours(1));

        var first = await SingleAsync(provider.GetSigningKeys(tenant), TestContext.Current.CancellationToken);
        sealedUp = true;
        var afterTheOutage = await SingleAsync(provider.GetSigningKeys(tenant), TestContext.Current.CancellationToken);

        Assert.Equal(first.KeyId, afterTheOutage.KeyId);
    }

    [Fact]
    public async Task ThePublishedSet_IsLetGo_OnceItsTenantIsReleased()
    {
        // The set kept against an outage is kept per key name, so a tenant gone for good must take its names'
        // sets with it, or a server whose tenants come and go keeps every set any of them ever published
        var ct = TestContext.Current.CancellationToken;
        using var rsa = RSA.Create(2048);
        var version = BareVersion(new RsaJsonWebKey().Apply(rsa.ExportParameters(false)));
        var custodian = new Mock<IKeyCustodian>();
        var sealedUp = false;
        custodian
            .Setup(c => c.GetKeyVersionsAsync("sign-key", It.IsAny<CancellationToken>()))
            .Returns(() => sealedUp ? Throwing() : new[] { version }.ToAsyncEnumerable());
        var tenants = new ServedTenants();
        var served = await tenants.ServeAsync(Tenant("g1"), ct);
        var provider = ProviderOver(custodian.Object, tenants.Catalog);

        await SingleAsync(provider.GetSigningKeys(served), ct);
        sealedUp = true;
        await SingleAsync(provider.GetSigningKeys(served), ct);

        tenants.Listed.Clear();
        await tenants.RefreshAsync(ct);
        await tenants.RefreshAfterThePauseAsync(ct);
        await Assert.ThrowsAsync<KeyCustodianUnavailableException>(
            () => SingleAsync(provider.GetSigningKeys(served), ct));
    }

    [Fact]
    public async Task ATenantCreatedAgainUnderAKeyName_KeepsItsSet_WhenTheFormerCreationIsReleased()
    {
        // The set is kept per tenant and key name, so releasing the former creation of a tenant does not take the
        // set the new creation published under the same key name
        var ct = TestContext.Current.CancellationToken;
        using var rsa = RSA.Create(2048);
        var version = BareVersion(new RsaJsonWebKey().Apply(rsa.ExportParameters(false)));
        var custodian = new Mock<IKeyCustodian>();
        var sealedUp = false;
        custodian
            .Setup(c => c.GetKeyVersionsAsync("sign-key", It.IsAny<CancellationToken>()))
            .Returns(() => sealedUp ? Throwing() : new[] { version }.ToAsyncEnumerable());
        var tenants = new ServedTenants();
        var former = await tenants.ServeAsync(Tenant("g1"), ct);
        var provider = ProviderOver(custodian.Object, tenants.Catalog);
        await SingleAsync(provider.GetSigningKeys(former), ct);

        tenants.Listed.Clear();
        var current = await tenants.ServeAsync(Tenant("g2"), ct);
        await SingleAsync(provider.GetSigningKeys(current), ct);
        await tenants.RefreshAfterThePauseAsync(ct);
        sealedUp = true;

        await SingleAsync(provider.GetSigningKeys(current), ct);
    }

    private static TenantDefinition Tenant(string generation) => new()
    {
        Id = TestIssuer.TenantId,
        Issuer = TestConstants.DefaultIssuer,
        Generation = generation,
        CustodianKeys = new CustodianHeldKeys { SigningKeyName = "sign-key", SigningAlgorithm = SigningAlgorithms.RS256 },
    };

    private static ExternalKeysProvider ProviderOver(IKeyCustodian custodian, ITenantCatalog catalog) => new(
        NullLogger<ExternalKeysProvider>.Instance,
        custodian,
        catalog,
        Options.Create(new OidcOptions { KeyRolloverPropagation = TimeSpan.FromHours(1) }),
        TimeProvider.System);

    [Fact]
    public async Task AColdStartHasNothingToServeAndSaysSo()
    {
        // The control for ThePublishedSetSurvivesAnOutageOnceItHasBeenRead. Falling back to an empty set would
        // publish a JWKS with no keys, which reads to a relying party as "this issuer signs nothing" rather than
        // as an outage, and it would make ThePublishedSetSurvivesAnOutageOnceItHasBeenRead pass on a provider
        // that swallows every failure.
        var custodian = new Mock<IKeyCustodian>();
        custodian
            .Setup(c => c.GetKeyVersionsAsync("sign-key", It.IsAny<CancellationToken>()))
            .Returns(Throwing);

        var (provider, tenant) = Provider(custodian.Object, TimeProvider.System, TimeSpan.FromHours(1));

        await Assert.ThrowsAsync<KeyCustodianUnavailableException>(
            () => SingleAsync(provider.GetSigningKeys(tenant), TestContext.Current.CancellationToken));
    }


    [Fact]
    public async Task AFailureThatWillNotClearStopsPublishingTheKey()
    {
        // The direction where stale is unsafe. A permanent failure is an operator disabling a key or revoking
        // this identity's read on it, so serving the previous set would keep publishing a key that was
        // deliberately retired, keep offering it to sign with, and keep advertising an encryption key nothing
        // can unwrap with - for the life of the process, since only a later success replaces the entry.
        using var rsa = RSA.Create(2048);
        var version = BareVersion(new RsaJsonWebKey().Apply(rsa.ExportParameters(false)));
        var custodian = new Mock<IKeyCustodian>();
        var revoked = false;
        custodian
            .Setup(c => c.GetKeyVersionsAsync("sign-key", It.IsAny<CancellationToken>()))
            .Returns(() => revoked
                ? Refusing()
                : new[] { version }.ToAsyncEnumerable());

        var (provider, tenant) = Provider(custodian.Object, TimeProvider.System, TimeSpan.FromHours(1));

        await SingleAsync(provider.GetSigningKeys(tenant), TestContext.Current.CancellationToken);
        revoked = true;

        await Assert.ThrowsAsync<KeyCustodianFailedException>(
            () => SingleAsync(provider.GetSigningKeys(tenant), TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task ASuccessfulReadReplacesWhatIsRemembered()
    {
        // Without this row the provider could serve the remembered set on every call, freeze the key set at the
        // first read, and publish nothing a rotation added - and every other row here would stay green.
        using var first = RSA.Create(2048);
        using var second = RSA.Create(2048);
        var rotated = false;
        var custodian = new Mock<IKeyCustodian>();
        custodian
            .Setup(c => c.GetKeyVersionsAsync("sign-key", It.IsAny<CancellationToken>()))
            .Returns(() => new[]
                {
                    VersionOf(rotated ? second : first, rotated ? "v2" : "v1"),
                }.ToAsyncEnumerable());

        var (provider, tenant) = Provider(custodian.Object, TimeProvider.System, TimeSpan.FromHours(1));

        var before = await SingleAsync(provider.GetSigningKeys(tenant), TestContext.Current.CancellationToken);
        rotated = true;
        var after = await SingleAsync(provider.GetSigningKeys(tenant), TestContext.Current.CancellationToken);

        Assert.Equal("v1", before.KeyId);
        Assert.Equal("v2", after.KeyId);
    }

    private static KeyVersion VersionOf(RSA rsa, string kid)
        => new(new RsaJsonWebKey().Apply(rsa.ExportParameters(false)) with { KeyId = kid },
            DateTimeOffset.MinValue);

    private static async IAsyncEnumerable<KeyVersion> Refusing()
    {
        await Task.Yield();
        throw new KeyCustodianFailedException(
            "list key versions", new InvalidOperationException("permission denied"));
#pragma warning disable CS0162 // Unreachable, and required: a method without a yield is not an iterator.
        yield break;
#pragma warning restore CS0162
    }

    private static async IAsyncEnumerable<KeyVersion> Throwing()
    {
        await Task.Yield();
        throw new KeyCustodianUnavailableException("list key versions", "sealed");
#pragma warning disable CS0162 // Unreachable, and required: a method without a yield is not an iterator.
        yield break;
#pragma warning restore CS0162
    }

    private static IKeyCustodian CustodianWith(string keyName, params KeyVersion[] versions)
    {
        var custodian = new Mock<IKeyCustodian>();
        custodian.Setup(c => c.GetKeyVersionsAsync(keyName, It.IsAny<CancellationToken>()))
            .Returns(versions.ToAsyncEnumerable());
        return custodian.Object;
    }

    // A version with an unset creation time and no kid, standing for a single non-rotating custodian key.
    private static KeyVersion BareVersion(JsonWebKey publicKey) => new(publicKey, DateTimeOffset.MinValue);

    // A version carrying the custodian-assigned kid and a creation time, for the produce-first ordering tests.
    private static KeyVersion VersionAt(string kid, DateTimeOffset createdAt)
    {
        using var rsa = RSA.Create(2048);
        var publicKey = new RsaJsonWebKey().Apply(rsa.ExportParameters(false)) with { KeyId = kid };
        return new KeyVersion(publicKey, createdAt);
    }

    private static async Task<JsonWebKey> SingleAsync(IAsyncEnumerable<JsonWebKey> keys, CancellationToken ct)
        => Assert.Single(await ToListAsync(keys, ct));

    private static async Task<List<JsonWebKey>> ToListAsync(IAsyncEnumerable<JsonWebKey> keys, CancellationToken ct)
    {
        var list = new List<JsonWebKey>();
        await foreach (var key in keys.WithCancellation(ct))
            list.Add(key);
        return list;
    }

    private static TimeProvider TimeAt(DateTimeOffset now) => new FakeTimeProvider(now);
}
