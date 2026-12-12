// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Security.Cryptography;
using Abblix.Jwt.Signing;
using Microsoft.Extensions.DependencyInjection;

namespace Abblix.Jwt;

/// <summary>Registers RFC 9964 signature algorithms.</summary>
public static class MlDsaServiceCollectionExtensions
{
    /// <summary>Enables the three RFC 9964 ML-DSA signature algorithms for local signing and verification.</summary>
    /// <exception cref="PlatformNotSupportedException">The runtime cannot provide ML-DSA.</exception>
    public static IServiceCollection AddMlDsaSignatures(this IServiceCollection services)
    {
        if (!MLDsa.IsSupported)
            throw new PlatformNotSupportedException("ML-DSA signing and verification require operating system support for ML-DSA.");

        return services
            .AddSignatureAlgorithm<AlgorithmKeyPair, MlDsaSigner>(SigningAlgorithms.MLDsa44)
            .AddSignatureAlgorithm<AlgorithmKeyPair, MlDsaSigner>(SigningAlgorithms.MLDsa65)
            .AddSignatureAlgorithm<AlgorithmKeyPair, MlDsaSigner>(SigningAlgorithms.MLDsa87);
    }
}
