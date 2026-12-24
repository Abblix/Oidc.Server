// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Abblix.Utils.Json;

/// <summary>
/// Reads a list of language tags in either of the shapes a JSON message carries it, and writes it as an array.
/// </summary>
/// <remarks>
/// OpenID Connect Core 1.0 defines <c>ui_locales</c> and <c>claims_locales</c> as space-separated lists; an array is
/// read as well, since clients send one. Every entry has to name a culture, so an absent entry is refused.
/// </remarks>
public class CultureListConverter : JsonConverter<CultureInfo[]?>
{
    private static readonly ArrayConverter<CultureInfo, CultureInfoConverter> Elements = new();

    /// <inheritdoc />
    /// <exception cref="JsonException">
    /// Thrown when the token is neither a string nor an array, or an entry is absent or names no culture.
    /// </exception>
    public override CultureInfo[]? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        if (reader.TokenType == JsonTokenType.String)
        {
            var tags = reader.GetString().NotNull("reader.GetString() != null");
            return [.. tags.Split(' ', StringSplitOptions.RemoveEmptyEntries).Select(CultureInfoConverter.FromName)];
        }

        // The serializer answers a JSON null for the list itself, so only an array gets here
        var cultures = Elements.Read(ref reader, typeToConvert, options).NotNull(nameof(Elements));

        var named = cultures.OfType<CultureInfo>().ToArray();
        return named.Length == cultures.Length
            ? named
            : throw new JsonException("A list of language tags has an entry that names no culture");
    }

    /// <inheritdoc />
    public override void Write(Utf8JsonWriter writer, CultureInfo[]? value, JsonSerializerOptions options)
        => Elements.Write(writer, value, options);
}
