// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Text.Json;

namespace Abblix.Jwt;

/// <summary>
/// Reads a JWK as the subtype identified by its key type.
/// </summary>
internal static class JsonWebKeySubtypes
{
    /// <summary>
    /// Reads <paramref name="json"/> as the subtype identified by <paramref name="keyType"/>.
    /// </summary>
    /// <exception cref="JsonException">The key type is unknown.</exception>
    public static JsonWebKey? Deserialize(string keyType, JsonElement json, JsonSerializerOptions options)
        => keyType switch
        {
            JsonWebKeyTypes.Rsa => json.Deserialize<RsaJsonWebKey>(options),
            JsonWebKeyTypes.EllipticCurve => json.Deserialize<EllipticCurveJsonWebKey>(options),
            JsonWebKeyTypes.Octet => json.Deserialize<OctetJsonWebKey>(options),
            JsonWebKeyTypes.AlgorithmKeyPair => json.Deserialize<AlgorithmKeyPair>(options),
            _ => throw new JsonException($"Unknown key type: {keyType}"),
        };
}
