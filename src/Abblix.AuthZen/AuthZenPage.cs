// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Text.Json;

namespace Abblix.AuthZen;

/// <summary>The page a search caller asks for (section 8.2.1).</summary>
public sealed record AuthZenPage
{
    /// <summary>The token the previous page ended with; absent or empty for the first page.</summary>
    public string? Token { get; init; }

    /// <summary>How many results this page may carry at most; zero asks for none.</summary>
    public long? Limit { get; init; }

    /// <summary>Attributes of the decision point's own, such as sorting; one that does not know them ignores them.</summary>
    public JsonElement? Properties { get; init; }
}
