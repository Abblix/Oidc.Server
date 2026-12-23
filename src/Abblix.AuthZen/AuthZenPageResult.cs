// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Text.Json.Nodes;
using System.Text.Json.Serialization;

namespace Abblix.AuthZen;

/// <summary>The page an answer is part of (section 8.2.2).</summary>
/// <param name="NextToken">The token for the page after this one; the empty string on the last page.</param>
/// <param name="Count">How many results this page carries; null when the decision point does not say.</param>
/// <param name="Total">
/// How many results the whole answer has, at the moment of this call; null when the decision point does not say.
/// </param>
/// <param name="Properties">Whatever the decision point adds about the page.</param>
public sealed record AuthZenPageResult(
    [property: JsonPropertyName("next_token")] string NextToken,
    long? Count = null,
    long? Total = null,
    JsonObject? Properties = null);
