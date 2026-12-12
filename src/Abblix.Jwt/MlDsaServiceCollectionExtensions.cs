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

internal static class MlDsaServiceCollectionExtensions
{
    internal static IServiceCollection AddPlatformSignatureAlgorithms(this IServiceCollection services)
    {
        if (!MLDsa.IsSupported)
            return services;

        return services
            .AddSignatureAlgorithm<AlgorithmKeyPair, MlDsaSigner>(SigningAlgorithms.MLDsa44)
            .AddSignatureAlgorithm<AlgorithmKeyPair, MlDsaSigner>(SigningAlgorithms.MLDsa65)
            .AddSignatureAlgorithm<AlgorithmKeyPair, MlDsaSigner>(SigningAlgorithms.MLDsa87);
    }
}
