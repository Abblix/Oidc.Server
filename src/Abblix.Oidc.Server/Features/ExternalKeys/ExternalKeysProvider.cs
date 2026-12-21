// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Collections.Concurrent;
using System.Runtime.CompilerServices;
using Abblix.Jwt;
using Abblix.Jwt.ExternalKeys;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Features.Issuer;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Abblix.Oidc.Server.Features.ExternalKeys;

/// <summary>
/// Publishes the public halves of an <see cref="IKeyCustodian"/>'s signing and encryption keys to the OIDC
/// pipeline, one entry per current key version. It never returns private material: each key is public-only, which
/// is the signal the crypto seam reads to route the private operation to the custodian by <c>kid</c>.
/// Version-awareness rides the produce/publish split of <see cref="IAuthServiceKeysProvider"/>: every version is
/// published (so a client can verify a signature or encrypt a JWE to any of them, and a rotation overlaps), while
/// the ACTIVE version - the newest one past the server's <see cref="OidcOptions.KeyRolloverPropagation"/> window -
/// leads the set, so the produce role signs and encrypts with it. A freshly rotated version stays announced
/// (published, trailing) until it clears the window, so a client that has not refreshed its JWKS cache never sees
/// a token produced with a version it lacks. One provider serves any custodian, so the Vault and Azure packages
/// carry no key provider of their own.
/// </summary>
public sealed partial class ExternalKeysProvider(
    ILogger<ExternalKeysProvider> logger,
    IKeyCustodian custodian,
    ITenantCatalog catalog,
    IOptions<OidcOptions> options,
    TimeProvider timeProvider)
    : IAuthServiceKeysProvider
{
    /// <summary>
    /// The refusal of a custodian placement that names no key to produce with.
    /// </summary>
    internal const string NoKeyNamed =
        "The keys are held by a custodian, and none is named to produce with: name the custodian's keys of the " +
        $"tenant in {nameof(TenantDefinition)}.{nameof(TenantDefinition.CustodianKeys)}.";

    private static CustodianHeldKeys KeysOf(TenantDefinition tenant)
        => tenant.CustodianKeys ?? throw new InvalidOperationException(NoKeyNamed);

    /// <inheritdoc />
    public bool SigningKeysArePublicOnly => true;

    /// <inheritdoc />
    public IAsyncEnumerable<JsonWebKey> GetSigningKeys(TenantDefinition tenant, bool includePrivateKeys = false)
    {
        var keys = KeysOf(tenant);
        return PublishAsync(tenant, keys.SigningKeyName, PublicKeyUsages.Signature, keys.SigningAlgorithm);
    }

    /// <inheritdoc />
    public IAsyncEnumerable<JsonWebKey> GetEncryptionKeys(TenantDefinition tenant, bool includePrivateKeys = false)
    {
        // No encrypted token means no encryption key; guessing a name would fail on a signing-only custodian.
        var keys = KeysOf(tenant);
        return keys.EncryptionKeyName is { } encryptionKeyName
            ? PublishAsync(tenant, encryptionKeyName, PublicKeyUsages.Encryption, keys.EncryptionAlgorithm)
            : AsyncEnumerable.Empty<JsonWebKey>();
    }

    // The last good set per tenant and key is served during a TEMPORARY outage, or verifiers reject good tokens; a
    // permanent failure means revocation. It may miss another instance's rotation, so it is reported.
    private readonly ConcurrentDictionary<(string Partition, string KeyName), IReadOnlyList<KeyVersion>>
        _lastPublished = new();

    private async IAsyncEnumerable<JsonWebKey> PublishAsync(
        TenantDefinition tenant,
        string keyName,
        string usage,
        string algorithm,
        [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        IReadOnlyList<KeyVersion> versions;
        try
        {
            versions = await custodian.GetKeyVersionsAsync(keyName, cancellationToken).ToListAsync(cancellationToken);
            var tenantKey = (TenantKey.PartitionOf(tenant), keyName);
            if (_lastPublished.TryAdd(tenantKey, versions))
                StoreTenantCatalog.ReleasedOf(catalog, tenant).Register(() => _lastPublished.TryRemove(tenantKey, out _));
            else
                _lastPublished[tenantKey] = versions;
        }
        catch (KeyCustodianUnavailableException failure)
        {
            // A cold start has nothing to fall back on, and saying so is the honest answer: the endpoint turns
            // this into the status that says whether to come back.
            if (!_lastPublished.TryGetValue((TenantKey.PartitionOf(tenant), keyName), out var lastKnown))
                throw;

            LogServingLastKnownKeys(keyName, lastKnown.Count, failure);
            versions = lastKnown;
        }

        // The custodian's version-specific kid is kept; the configured key name is the fallback for a single-version
        // custodian that sets none.
        var published = versions
            .ProduceFirst(version => version.CreatedAt, timeProvider.GetUtcNow(), options.Value.KeyRolloverPropagation)
            .Select(version => version.PublicKey with
            {
                Usage = usage,
                KeyId = version.PublicKey.KeyId ?? keyName,
                Algorithm = algorithm,
            });

        foreach (var key in published)
            yield return key;
    }
}
