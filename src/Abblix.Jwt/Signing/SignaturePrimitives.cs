// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using Microsoft.Extensions.DependencyInjection;

namespace Abblix.Jwt.Signing;

/// <summary>Resolves the primitive for one signature operation, giving a host's registration precedence.</summary>
internal static class SignaturePrimitives
{
    internal static bool VerifyRegistered<TKey>(
        this IServiceProvider services, TKey key, string algorithm, byte[] data, byte[] signature)
        where TKey : JsonWebKey
        => services.GetKeyedService<ISignatureAlgorithm<TKey>>(algorithm)?.Verify(key, data, signature) == true;

    internal static byte[] SignRegistered<TKey>(this IServiceProvider services, TKey key, string algorithm, byte[] data)
        where TKey : JsonWebKey
        => services.GetRequiredKeyedService<ISignatureAlgorithm<TKey>>(algorithm).Sign(key, data);

    internal static bool VerifyWithAkp(this IServiceProvider services, AlgorithmKeyPair key, string algorithm,
        byte[] data, byte[] signature, bool allowPlatform)
        => MlDsaParameters.Resolve(services, algorithm, allowPlatform)?.Verify(key, data, signature) == true;

    internal static byte[] SignWithAkp(this IServiceProvider services, AlgorithmKeyPair key, string algorithm, byte[] data)
    {
        var signer = MlDsaParameters.Resolve(services, algorithm, key.Algorithm == algorithm)
            ?? throw new InvalidOperationException($"Signing with '{algorithm}' is unavailable for this AKP.");
        return signer.Sign(key, data);
    }
}
