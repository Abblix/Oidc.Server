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

/// <summary>Maps the RFC 9964 names to FIPS 204 parameter sets.</summary>
internal static class MlDsaParameters
{
    public static IEnumerable<string> SupportedAlgorithms => MLDsa.IsSupported
        ? [SigningAlgorithms.MLDsa44, SigningAlgorithms.MLDsa65, SigningAlgorithms.MLDsa87]
        : [];

    /// <summary>Whether the host explicitly allows this algorithm for an incoming signature.</summary>
    public static bool CanVerify(string? algorithm, IReadOnlySet<string>? allowed, bool trustIssuerKey)
        => algorithm != null && IsSupported(algorithm)
            && (allowed is { Count: > 0 } ? allowed.Contains(algorithm, StringComparer.Ordinal) : trustIssuerKey);

    private static bool IsSupported(string algorithm) => For(algorithm) != null && MLDsa.IsSupported;

    public static ISignatureAlgorithm<AlgorithmKeyPair>? Resolve(
        IServiceProvider services, string algorithm, bool allowPlatform)
        => services.GetKeyedService<ISignatureAlgorithm<AlgorithmKeyPair>>(algorithm)
           ?? (allowPlatform && IsSupported(algorithm) ? new MlDsaSigner(algorithm) : null);

    public static MLDsaAlgorithm? For(string? algorithm) => algorithm switch
    {
        SigningAlgorithms.MLDsa44 => MLDsaAlgorithm.MLDsa44,
        SigningAlgorithms.MLDsa65 => MLDsaAlgorithm.MLDsa65,
        SigningAlgorithms.MLDsa87 => MLDsaAlgorithm.MLDsa87,
        _ => null,
    };
}
