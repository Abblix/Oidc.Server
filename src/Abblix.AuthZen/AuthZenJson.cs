// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Text.Json;
using System.Text.Json.Serialization;

namespace Abblix.AuthZen;

/// <summary>How both sides read and write the protocol's JSON, whatever the host's own settings are.</summary>
public static class AuthZenJson
{
    /// <summary>
    /// Member names are exact and never repeat, and a null is omitted (section 11.5); unknown members are ignored, and
    /// an integer is a JSON number of integral value (section 10.1.1).
    /// </summary>
    public static JsonSerializerOptions Options { get; } = Create();

    private static JsonSerializerOptions Create()
    {
        var options = new JsonSerializerOptions(JsonSerializerDefaults.Web)
        {
            DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
            AllowDuplicateProperties = false,
            PropertyNameCaseInsensitive = false,
            NumberHandling = JsonNumberHandling.Strict,
            Converters = { new IntegerConverter() },
        };
        options.MakeReadOnly(populateMissingResolver: true);

        return options;
    }
}
