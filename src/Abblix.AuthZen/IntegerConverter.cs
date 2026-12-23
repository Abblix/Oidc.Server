// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Text.Json;
using System.Text.Json.Serialization;

namespace Abblix.AuthZen;

/// <summary>
/// Reads an integer as section 10.1.1 has it, a JSON number: any number of integral value, so <c>1.0</c> and <c>1e0</c>
/// are one. A value beyond <see cref="long"/> is read as its end of the range.
/// </summary>
internal sealed class IntegerConverter : JsonConverter<long>
{
    public override long Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        if (reader.TokenType != JsonTokenType.Number)
            throw new JsonException();

        if (reader.TryGetInt64(out var exact))
            return exact;

        if (!reader.TryGetDecimal(out var number))
        {
            // Beyond the range of decimal there is no fraction left to speak of.
            return reader.GetDouble() > 0 ? long.MaxValue : long.MinValue;
        }

        if (number != decimal.Truncate(number))
            throw new JsonException();

        return (long)Math.Clamp(number, long.MinValue, long.MaxValue);
    }

    public override void Write(Utf8JsonWriter writer, long value, JsonSerializerOptions options)
        => writer.WriteNumberValue(value);
}
