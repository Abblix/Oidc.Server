// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Text.Json;
using System.Text.Json.Serialization;

namespace Abblix.Jwt;

/// <summary>
/// Reads and writes a <see cref="JsonWebKeySet"/>, leaving out the keys of a set the library does not understand.
/// </summary>
public sealed class JsonWebKeySetConverter : JsonConverter<JsonWebKeySet>
{
    /// <inheritdoc />
    public override JsonWebKeySet Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
        => JsonSerializer.Deserialize<JsonWebKeySetDocument>(ref reader, options)!.ToKeySet(options);

    /// <inheritdoc />
    public override void Write(Utf8JsonWriter writer, JsonWebKeySet value, JsonSerializerOptions options)
    {
        writer.WriteStartObject();
        writer.WritePropertyName(JsonWebKeySet.KeysMember);
        JsonSerializer.Serialize(writer, value.Keys, options);
        writer.WriteEndObject();
    }
}
