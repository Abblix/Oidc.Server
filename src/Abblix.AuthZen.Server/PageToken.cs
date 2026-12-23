// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Buffers;
using System.Buffers.Text;
using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;

namespace Abblix.AuthZen.Server;

/// <summary>
/// The token of the next page (section 8.2): where it starts, how long it is, and the search and request it continues,
/// so a request changed on the way, or sent to another search, is refused without the server remembering any.
/// </summary>
internal static class PageToken
{
    private const char Separator = '.';

    public static string Issue(int offset, int limit, string fingerprint)
        => string.Create(CultureInfo.InvariantCulture, $"{offset}{Separator}{limit}{Separator}{fingerprint}");

    /// <summary>What the token stands for; false when it was not issued for this request.</summary>
    public static bool TryRead(string token, string fingerprint, out int offset, out int limit)
    {
        offset = 0;
        limit = 0;

        return token.Split(Separator) is [var from, var length, var continued]
            && string.Equals(continued, fingerprint, StringComparison.Ordinal)
            && int.TryParse(from, NumberStyles.None, CultureInfo.InvariantCulture, out offset)
            && int.TryParse(length, NumberStyles.None, CultureInfo.InvariantCulture, out limit);
    }

    /// <summary>
    /// Which search is asked what, whatever order its members came in (section 10.1.1 gives the order no meaning). The
    /// request types are one per search, so the type names the search.
    /// </summary>
    public static string Fingerprint<TRequest>(TRequest request)
    {
        var buffer = new ArrayBufferWriter<byte>();
        using (var writer = new Utf8JsonWriter(buffer))
        {
            writer.WriteStartArray();
            writer.WriteStringValue(typeof(TRequest).Name);
            WriteOrdered(JsonSerializer.SerializeToElement(request, AuthZenJson.Options), writer);
            writer.WriteEndArray();
        }

        return Base64Url.EncodeToString(SHA256.HashData(buffer.WrittenSpan));
    }

    private static void WriteOrdered(JsonElement element, Utf8JsonWriter writer)
    {
        if (element.ValueKind is JsonValueKind.Object)
        {
            writer.WriteStartObject();
            foreach (var member in element.EnumerateObject().OrderBy(member => member.Name, StringComparer.Ordinal))
            {
                writer.WritePropertyName(member.Name);
                WriteOrdered(member.Value, writer);
            }

            writer.WriteEndObject();
        }
        else if (element.ValueKind is JsonValueKind.Array)
        {
            writer.WriteStartArray();
            foreach (var item in element.EnumerateArray())
                WriteOrdered(item, writer);

            writer.WriteEndArray();
        }
        else
        {
            element.WriteTo(writer);
        }
    }
}
