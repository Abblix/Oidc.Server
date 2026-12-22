// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Text.Json.Nodes;

namespace Abblix.AuthZen;

/// <summary>The Search response (section 8.3), carrying resources.</summary>
public sealed record ResourceSearchResponse
{
    /// <summary>Where this page sits in the whole answer; absent when the caller asked for no pages.</summary>
    public AuthZenPageResult? Page { get; init; }

    /// <summary>Whatever the decision point adds to the answer.</summary>
    public JsonObject? Context { get; init; }

    /// <summary>The resources the subject may act on, as many as this page carries.</summary>
    public required IReadOnlyList<AuthZenEntity> Results { get; init; }
}
