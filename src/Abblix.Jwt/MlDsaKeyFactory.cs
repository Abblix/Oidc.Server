// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Security.Cryptography;

namespace Abblix.Jwt;

/// <summary>Generates an RFC 9964 signing key pair with the platform provider.</summary>
internal static class MlDsaKeyFactory
{
    internal static AlgorithmKeyPair Create(string algorithm)
    {
        var parameters = MlDsaParameters.For(algorithm)
            ?? throw new ArgumentException($"Unknown ML-DSA algorithm '{algorithm}'.", nameof(algorithm));
        if (!MLDsa.IsSupported)
            throw new PlatformNotSupportedException("Generating ML-DSA keys requires operating system support for ML-DSA.");

        using var key = MLDsa.GenerateKey(parameters);
        var pair = new AlgorithmKeyPair
        {
            Algorithm = algorithm,
            PublicKey = key.ExportMLDsaPublicKey(),
            PrivateSeed = key.ExportMLDsaPrivateSeed(),
            Usage = PublicKeyUsages.Signature,
        };
        pair.KeyId = pair.ComputeJwkThumbprintBase64Url();
        return pair;
    }
}
