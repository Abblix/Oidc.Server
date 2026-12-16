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
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Interfaces;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Moq;
using Xunit;
using Abblix.Oidc.Server.Features.MultiTenancy;

namespace Abblix.Oidc.Server.UnitTests.Common.Interfaces;

public class AuthServiceKeysProviderExtensionsTests
{
    [Fact]
    public async Task GetPublishedKeysAsync_AddsAsymmetricEncryptionKeysMarkedEnc_AndOmitsSymmetric()
    {
        var signingKey = JsonWebKeyFactory
            .CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256)
            .Sanitize(includePrivateKeys: false);
        // Proves the publication marks it use=sig rather than relying on config
        signingKey.Usage = null;

        var encryptionKey = JsonWebKeyFactory
            .CreateRsa(PublicKeyUsages.Encryption, EncryptionAlgorithms.KeyManagement.RsaOaep256)
            .Sanitize(includePrivateKeys: false);
        // Proves the publication marks it use=enc rather than relying on config
        encryptionKey.Usage = null;

        // A symmetric key published public-only has no key bytes and no public half, so it cannot be shared.
        var symmetricKey = new OctetJsonWebKey { KeyId = "sym-enc" };

        var provider = new Mock<IAuthServiceKeysProvider>();
        provider.Setup(p => p.GetSigningKeys(TestTenant.Matched, It.IsAny<bool>())).Returns(new[] { signingKey }.ToAsyncEnumerable());
        provider.Setup(p => p.GetEncryptionKeys(TestTenant.Matched, It.IsAny<bool>()))
            .Returns(new JsonWebKey[] { encryptionKey, symmetricKey }.ToAsyncEnumerable());

        var published = await provider.Object.GetPublishedKeysAsync(SingleIssuer.Tenant, NullLogger<IAuthServiceKeysProvider>.Instance);

        Assert.Contains(published, k => k.KeyId == signingKey.KeyId && k.Usage == PublicKeyUsages.Signature);

        Assert.Contains(published, k => k.KeyId == encryptionKey.KeyId && k.Usage == PublicKeyUsages.Encryption);

        Assert.DoesNotContain(published, k => k.KeyId == "sym-enc");
        Assert.All(published, k => Assert.False(k.HasPrivateKey));
    }

    [Fact]
    public async Task GetPublishedKeysAsync_NeverPublishesSymmetricKey_EvenWhenProviderReturnsItsSecret()
    {
        // A provider handing over a symmetric key with its secret: the key must not reach the public JWKS,
        // not even as an empty shell.
        var secretBearingSymmetricKey = new OctetJsonWebKey
        {
            KeyId = "sym-enc",
            KeyValue = [1, 2, 3, 4, 5, 6, 7, 8],
        };
        Assert.True(secretBearingSymmetricKey.HasPrivateKey);

        var provider = new Mock<IAuthServiceKeysProvider>();
        provider.Setup(p => p.GetSigningKeys(TestTenant.Matched, It.IsAny<bool>())).Returns(Array.Empty<JsonWebKey>().ToAsyncEnumerable());
        provider.Setup(p => p.GetEncryptionKeys(TestTenant.Matched, It.IsAny<bool>()))
            .Returns(new JsonWebKey[] { secretBearingSymmetricKey }.ToAsyncEnumerable());

        var logger = new CapturingLogger<IAuthServiceKeysProvider>();

        var published = await provider.Object.GetPublishedKeysAsync(SingleIssuer.Tenant, logger);

        Assert.DoesNotContain(published, k => k.KeyId == "sym-enc");
        Assert.DoesNotContain(published, k => k is OctetJsonWebKey);

        Assert.All(published, k => Assert.False(k.HasPrivateKey));

        Assert.Contains(logger.Entries, e => e.Level == LogLevel.Warning);
    }

    [Fact]
    public async Task GetPublishedKeysAsync_PublishesBothRoles_WhenOneKeyServesSigningAndEncryption()
    {
        // A host may serve one key in both roles; the two entries share a kid and are told apart by use.
        var dualUseKey = JsonWebKeyFactory
            .CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256)
            .Sanitize(includePrivateKeys: false);

        var provider = new Mock<IAuthServiceKeysProvider>();
        provider.Setup(p => p.GetSigningKeys(TestTenant.Matched, It.IsAny<bool>())).Returns(new[] { dualUseKey }.ToAsyncEnumerable());
        provider.Setup(p => p.GetEncryptionKeys(TestTenant.Matched, It.IsAny<bool>())).Returns(new[] { dualUseKey }.ToAsyncEnumerable());

        var published = await provider.Object.GetPublishedKeysAsync(SingleIssuer.Tenant, NullLogger<IAuthServiceKeysProvider>.Instance);

        var entries = published.Where(k => k.KeyId == dualUseKey.KeyId).ToArray();
        Assert.Equal(2, entries.Length);
        Assert.Contains(entries, k => k.Usage == PublicKeyUsages.Signature);
        Assert.Contains(entries, k => k.Usage == PublicKeyUsages.Encryption);
        Assert.All(published, k => Assert.False(k.HasPrivateKey));
    }

    [Fact]
    public async Task GetPublishedKeysAsync_StripsPrivateMaterialAndWarns_WhenProviderLeaksPrivateKey()
    {
        var privateBearingKey = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.RS256);
        Assert.True(privateBearingKey.HasPrivateKey);

        var provider = new Mock<IAuthServiceKeysProvider>();
        provider.Setup(p => p.GetSigningKeys(TestTenant.Matched, It.IsAny<bool>())).Returns(new[] { privateBearingKey }.ToAsyncEnumerable());
        provider.Setup(p => p.GetEncryptionKeys(TestTenant.Matched, It.IsAny<bool>())).Returns(Array.Empty<JsonWebKey>().ToAsyncEnumerable());

        var logger = new CapturingLogger<IAuthServiceKeysProvider>();

        var published = await provider.Object.GetPublishedKeysAsync(SingleIssuer.Tenant, logger);

        var publishedKey = Assert.Single(published);
        Assert.Equal(privateBearingKey.KeyId, publishedKey.KeyId);
        Assert.False(publishedKey.HasPrivateKey);

        Assert.Contains(logger.Entries, e => e.Level == LogLevel.Warning);
    }

    // Records levels without coupling to the [LoggerMessage] call shape.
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
}
