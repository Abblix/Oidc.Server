// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Text.Json;

namespace Abblix.Oidc.Server.Common;

/// <summary>
/// How deep the arrays and objects a client sends in a request may nest in one another.
/// </summary>
/// <remarks>
/// RFC 8259 section 9: "An implementation may set limits on the maximum depth of nesting." A value kept with the
/// request is stored and sent back inside other objects, so it has to stay below the limit of each of them: a hundred
/// nested messages in Protocol Buffers, of which one object takes three, and 32 levels in the JSON answers of
/// ASP.NET Core MVC.
/// </remarks>
internal static class JsonNesting
{
    /// <summary>
    /// The most levels a value may have, the value itself being the first when it is an array or an object.
    /// </summary>
    public const int Deepest = 24;

    /// <summary>
    /// Whether <paramref name="value"/> has at most <see cref="Deepest"/> levels.
    /// </summary>
    public static bool IsWithinLimit(JsonElement value) => HasAtMost(Deepest, value);

    private static bool HasAtMost(int levels, JsonElement value)
        => value.ValueKind switch
        {
            JsonValueKind.Array => levels > 0 && value.EnumerateArray().All(item => HasAtMost(levels - 1, item)),
            JsonValueKind.Object => levels > 0 &&
                                    value.EnumerateObject().All(member => HasAtMost(levels - 1, member.Value)),
            _ => true,
        };
}
