// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Security.Cryptography;

namespace Abblix.Jwt.Signing;

/// <summary>Signs and verifies the JWS signing input with the empty RFC 9964 context.</summary>
internal sealed class MlDsaSigner(string algorithm) : ISignatureAlgorithm<AlgorithmKeyPair>
{
    private readonly MLDsaAlgorithm _parameters = MlDsaParameters.For(algorithm)
        ?? throw new ArgumentOutOfRangeException(nameof(algorithm));

    /// <inheritdoc/>
    public string Algorithm => algorithm;

    /// <inheritdoc/>
    public bool Accepts(AlgorithmKeyPair key)
    {
        if (!HasValidParameters(key))
            return false;
        if (key.PrivateSeed == null)
            return true;

        using var signer = MLDsa.ImportMLDsaPrivateSeed(_parameters, key.PrivateSeed);
        return MatchesPublicKey(signer, key);
    }

    private bool HasValidParameters(AlgorithmKeyPair key) => key.Algorithm == algorithm && key.HasPublicKey
        && (key.PrivateSeed == null || key.PrivateSeed.Length == _parameters.PrivateSeedSizeInBytes);

    private static bool MatchesPublicKey(MLDsa signer, AlgorithmKeyPair key)
        => signer.ExportMLDsaPublicKey().AsSpan().SequenceEqual(key.PublicKey);

    /// <inheritdoc/>
    public byte[] Sign(AlgorithmKeyPair key, byte[] data)
    {
        if (!HasValidParameters(key) || key.PrivateSeed is null)
            throw new CryptographicException($"Signing with {algorithm} requires a matching public key and private seed.");

        using var signer = MLDsa.ImportMLDsaPrivateSeed(_parameters, key.PrivateSeed);
        if (!MatchesPublicKey(signer, key))
            throw new CryptographicException("The private seed does not match the AKP public key.");

        return signer.SignData(data);
    }

    /// <inheritdoc/>
    public bool Verify(AlgorithmKeyPair key, byte[] data, byte[] signature)
    {
        if (!HasValidParameters(key) || signature.Length != _parameters.SignatureSizeInBytes)
            return false;

        using var verifier = MLDsa.ImportMLDsaPublicKey(_parameters, key.PublicKey!);
        return verifier.VerifyData(data, signature);
    }
}
