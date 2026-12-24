// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using Abblix.Jwt.Encryption;

using Microsoft.Extensions.DependencyInjection;

namespace Abblix.Jwt;

/// <summary>
/// Provides access to the collections of JWE algorithms supported by the JWT infrastructure.
/// Projects both sets - key-management algorithms (the JWE <c>alg</c>, e.g. "RSA-OAEP-256") and
/// content-encryption algorithms (the JWE <c>enc</c>, e.g. "A256GCM") - from the live keyed
/// <see cref="IKeyManagementAlgorithm{TJsonWebKey}"/> and <see cref="IContentEncryptionAlgorithm"/> registrations, so
/// discovery always reflects exactly the encryptors the host currently has registered - including
/// algorithms the host added or replaced - with no registration-time bookkeeping to keep in sync.
/// </summary>
/// <remarks>
/// The enumerated key types mirror the dispatch switch in <see cref="JsonWebTokenEncryptor"/>: an
/// encryptor registered for any other <see cref="JsonWebKey"/> subtype is unreachable at run time,
/// so it is deliberately not advertised. The enumeration order (RSA, EC, octet) is the order these
/// algorithms appear in the discovery document, which consumers read verbatim.
/// </remarks>
public sealed class EncryptionAlgorithmsProvider(IServiceProvider serviceProvider)
{
    /// <summary>
    /// Whether <paramref name="key"/> may encrypt a JWE with the key management algorithm
    /// <paramref name="keyManagementAlgorithm"/>: it declares that algorithm or none, an algorithm of that name is
    /// registered for the key's type, and that algorithm accepts the key's material.
    /// </summary>
    /// <remarks>
    /// RFC 8725 section 3.1: "each key MUST be used with exactly one algorithm, and this MUST be checked when the
    /// cryptographic operation is performed", so a key declaring another algorithm is refused; RFC 7517 section 4.4
    /// makes <c>alg</c> optional, so a key declaring none is judged by its type and material.
    /// </remarks>
    /// <param name="key">The key asked about.</param>
    /// <param name="keyManagementAlgorithm">The JWE <c>alg</c> it would be used with.</param>
    public bool CanEncrypt(JsonWebKey key, string keyManagementAlgorithm)
        => (key.Algorithm ?? keyManagementAlgorithm) == keyManagementAlgorithm && key switch
        {
            RsaJsonWebKey rsaKey => Accepts(rsaKey, keyManagementAlgorithm),
            EllipticCurveJsonWebKey ellipticCurveKey => Accepts(ellipticCurveKey, keyManagementAlgorithm),
            OctetJsonWebKey octetKey => Accepts(octetKey, keyManagementAlgorithm),
            _ => false,
        };

    /// <summary>
    /// Whether an algorithm of that name is registered for keys of type <typeparamref name="TJsonWebKey"/>, whatever
    /// any one key's material: a symmetric algorithm is one registered for octet keys.
    /// </summary>
    /// <param name="keyManagementAlgorithm">The JWE <c>alg</c> asked about.</param>
    /// <typeparam name="TJsonWebKey">The key type asked about.</typeparam>
    internal bool IsRegisteredFor<TJsonWebKey>(string keyManagementAlgorithm) where TJsonWebKey : JsonWebKey
        => serviceProvider.GetKeyedService<IKeyManagementAlgorithm<TJsonWebKey>>(keyManagementAlgorithm) is not null;

    private bool Accepts<TJsonWebKey>(TJsonWebKey key, string keyManagementAlgorithm) where TJsonWebKey : JsonWebKey
        => serviceProvider.GetKeyedService<IKeyManagementAlgorithm<TJsonWebKey>>(keyManagementAlgorithm) is { } algorithm &&
           algorithm.Accepts(key);

    /// <summary>
    /// Gets the supported JWE key-management algorithms (the <c>alg</c> values, e.g. "RSA-OAEP-256").
    /// </summary>
    public IEnumerable<string> KeyManagementAlgorithms =>
        KeyManagementAlgorithmsFor<RsaJsonWebKey>()
            .Concat(KeyManagementAlgorithmsFor<EllipticCurveJsonWebKey>())
            .Concat(KeyManagementAlgorithmsFor<OctetJsonWebKey>())
            .Distinct();

    /// <summary>
    /// Gets the supported JWE content-encryption algorithms (the <c>enc</c> values, e.g. "A256GCM").
    /// </summary>
    public IEnumerable<string> ContentEncryptionAlgorithms
        => serviceProvider
            .GetKeyedServices<IContentEncryptionAlgorithm>(KeyedService.AnyKey)
            .Select(encryptor => encryptor.Algorithm)
            .Distinct();

    private IEnumerable<string> KeyManagementAlgorithmsFor<TJsonWebKey>() where TJsonWebKey : JsonWebKey
        => serviceProvider
            .GetKeyedServices<IKeyManagementAlgorithm<TJsonWebKey>>(KeyedService.AnyKey)
            .Select(encryptor => encryptor.Algorithm);
}
