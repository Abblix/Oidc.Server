// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Text.Json;
using System.Text.Unicode;

namespace Abblix.Utils;

/// <summary>
/// Tells whether the text of a JSON document can be read.
/// </summary>
public static class JsonText
{
    /// <summary>
    /// Whether <paramref name="utf8Json"/> is UTF-8 and every member name and string in it reads as Unicode text.
    /// </summary>
    /// <remarks>
    /// The JSON reader checks the encoding of a string only when the string is read, and an escape naming half of a
    /// surrogate pair passes every check until then, so a document that parses can still throw from the first value
    /// a caller reads. Every name and string is read here once, so such a document is refused where it arrives.
    /// Malformed JSON is left for the parser to refuse.
    /// </remarks>
    /// <param name="utf8Json">The JSON document.</param>
    /// <returns>False when a member name or a string of the document is not Unicode text.</returns>
    public static bool IsUnicode(ReadOnlySpan<byte> utf8Json)
    {
        if (!Utf8.IsValid(utf8Json))
            return false;

        var reader = new Utf8JsonReader(utf8Json);
        try
        {
            while (reader.Read())
            {
                if (reader.TokenType is JsonTokenType.PropertyName or JsonTokenType.String)
                    reader.GetString();
            }
        }
        catch (InvalidOperationException)
        {
            return false;
        }
        catch (JsonException)
        {
            // Malformed JSON, which the parser refuses in its own terms
        }

        return true;
    }
}
