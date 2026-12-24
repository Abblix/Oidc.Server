// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Text.Json;

namespace Abblix.Jwt;

/// <summary>
/// How often a JSON object names a member.
/// </summary>
internal static class JsonMemberNames
{
    /// <summary>
    /// The first name an object gives to more than one of its members, or null when each name is given once.
    /// </summary>
    /// <param name="value">The object, whose nested objects are not looked into.</param>
    public static string? FirstRepeated(JsonElement value)
    {
        var names = new HashSet<string>(StringComparer.Ordinal);
        return value.EnumerateObject().Select(member => member.Name).FirstOrDefault(name => !names.Add(name));
    }
}
