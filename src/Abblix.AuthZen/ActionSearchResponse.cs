// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Text.Json.Nodes;

namespace Abblix.AuthZen;

/// <summary>The Search response (section 8.3), carrying actions.</summary>
/// <remarks>
/// The <c>page</c> object appears only when the caller asked for pages: the specification makes it
/// mandatory when a response does not carry the whole set and optional otherwise, and a caller that
/// never mentioned pages is handed the whole set.
/// </remarks>
public sealed record ActionSearchResponse
{
    /// <summary>Where this page sits in the whole answer.</summary>
    public AuthZenPageResult? Page { get; init; }

    /// <summary>Whatever the decision point adds to the answer.</summary>
    public JsonObject? Context { get; init; }

    /// <summary>The actions the subject may perform, as many as this page carries.</summary>
    public required IReadOnlyList<AuthZenAction> Results { get; init; }
}
