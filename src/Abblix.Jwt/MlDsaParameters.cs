// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Security.Cryptography;

namespace Abblix.Jwt;

/// <summary>Maps the RFC 9964 names to FIPS 204 parameter sets.</summary>
internal static class MlDsaParameters
{
    public static MLDsaAlgorithm? For(string? algorithm) => algorithm switch
    {
        SigningAlgorithms.MLDsa44 => MLDsaAlgorithm.MLDsa44,
        SigningAlgorithms.MLDsa65 => MLDsaAlgorithm.MLDsa65,
        SigningAlgorithms.MLDsa87 => MLDsaAlgorithm.MLDsa87,
        _ => null,
    };
}
