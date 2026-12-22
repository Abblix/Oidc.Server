// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Text.Json.Nodes;

namespace Abblix.AuthZen;

/// <summary>The Decision (section 5.5): allowed or not, and whatever the decision point adds.</summary>
/// <remarks>
/// The context is an open object by the specification's own words - "the actual semantics and format
/// of the context object are an implementation concern" (section 5.5.2) - so it is a
/// <see cref="JsonObject"/> the decision point fills. A batch that stops early answers with a copy that names its
/// semantic under <c>reason</c>, where the decision point gave no reason of its own.
/// </remarks>
public sealed record AuthZenDecision
{
    /// <summary>Whether the action is allowed.</summary>
    public required bool Decision { get; init; }

    /// <summary>Whatever the decision point adds to the decision.</summary>
    public JsonObject? Context { get; init; }
}
