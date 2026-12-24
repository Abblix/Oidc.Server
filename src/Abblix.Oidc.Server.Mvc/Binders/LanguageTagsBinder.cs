// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Globalization;
using Abblix.Oidc.Server.DeclarativeBinding;
using Abblix.Oidc.Server.Mvc.Attributes;
using Abblix.Utils;
using Microsoft.Extensions.Primitives;

namespace Abblix.Oidc.Server.Mvc.Binders;

/// <summary>
/// Binds a protocol parameter that lists language tags, each of which has to name a language.
/// </summary>
[Binds(typeof(CultureListAttribute))]
internal sealed class LanguageTagsBinder : ModelBinderBase
{
    /// <summary>
    /// Reads the tags in the order the client prefers them. One that names no language fails the binding, which the
    /// base binder records against the parameter.
    /// </summary>
    /// <param name="type">The target type for the binding.</param>
    /// <param name="values">The values to parse.</param>
    /// <param name="result">The cultures the tags name.</param>
    /// <returns>True, unless the type cannot hold the cultures.</returns>
    protected override bool TryParse(Type type, StringValues values, out object? result)
    {
        var cultures = values.OfType<string>().SelectMany(Parse).ToArray();
        result = type.IsInstanceOfType(cultures) ? cultures : null;
        return result is not null;
    }

    private static IEnumerable<CultureInfo> Parse(string value)
        => LanguageTag.TryParseList(value, out var cultures)
            ? cultures
            : throw new FormatException($"'{value}' has a tag that names no language");
}
