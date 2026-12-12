// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Text.Json;
using System.Text.Json.Serialization;
using Abblix.Utils.Json;

namespace Abblix.Jwt;

/// <summary>An RFC 9964 algorithm key pair.</summary>
public sealed record AlgorithmKeyPair : JsonWebKey, IJsonOnDeserialized
{
    /// <inheritdoc/>
    [JsonPropertyName(JsonWebKeyPropertyNames.KeyType)]
    [JsonPropertyOrder(1)]
    [JsonInclude]
    public override string KeyType => JsonWebKeyTypes.AlgorithmKeyPair;

    /// <summary>The raw public key for the declared algorithm.</summary>
    [JsonPropertyName(JsonWebKeyPropertyNames.PublicKey)]
    [JsonConverter(typeof(Base64UrlTextEncoderConverter))]
    public byte[]? PublicKey { get; set; }

    /// <summary>The private seed. Omitted from the public key.</summary>
    [JsonPropertyName(JsonWebKeyPropertyNames.PrivateSeed)]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    [JsonConverter(typeof(Base64UrlTextEncoderConverter))]
    public byte[]? PrivateSeed { get; set; }

    /// <inheritdoc/>
    [JsonIgnore]
    public override bool HasPublicKey => MlDsaParameters.For(Algorithm) is { } parameters
        && PublicKey?.Length == parameters.PublicKeySizeInBytes;

    /// <inheritdoc/>
    [JsonIgnore]
    public override bool HasPrivateKey => PrivateSeed is { Length: > 0 };

    void IJsonOnDeserialized.OnDeserialized()
    {
        if (!HasPublicKey)
            throw new JsonException("An ML-DSA AKP requires its algorithm and a public key of the matching size.");

        if (PrivateSeed is not null and not { Length: 32 })
            throw new JsonException("An ML-DSA private seed must be 32 bytes.");
    }

    /// <inheritdoc/>
    public override JsonWebKey Sanitize(bool includePrivateKeys) => includePrivateKeys switch
    {
        false => this with { PrivateSeed = null },
        true when HasPrivateKey => this,
        _ => throw new InvalidOperationException($"There is no private key for kid={KeyId}"),
    };

    /// <inheritdoc/>
    protected override void WriteCanonicalMembers(Utf8JsonWriter writer)
    {
        writer.WriteString(JsonWebKeyPropertyNames.Algorithm, Require(JsonWebKeyPropertyNames.Algorithm, Algorithm));
        writer.WriteString(JsonWebKeyPropertyNames.KeyType, KeyType);
        writer.WriteString(JsonWebKeyPropertyNames.PublicKey, Encode(JsonWebKeyPropertyNames.PublicKey, PublicKey));
    }
}
