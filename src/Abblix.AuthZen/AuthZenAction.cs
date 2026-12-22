// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Text.Json;

namespace Abblix.AuthZen;

/// <summary>An action as it arrives on the wire: a name and whatever attributes the caller attached (section 5.3).</summary>
/// <remarks>
/// The name is REQUIRED by the specification and nullable here for the reason
/// <see cref="AuthZenEntity"/> gives.
/// </remarks>
public sealed record AuthZenAction
{
    /// <summary>The action's name.</summary>
    public string? Name { get; init; }

    /// <summary>Additional attributes, kept as sent: what they mean is the decision point's business.</summary>
    public JsonElement? Properties { get; init; }
}
