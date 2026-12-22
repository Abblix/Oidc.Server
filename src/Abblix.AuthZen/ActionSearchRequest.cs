// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Text.Json;

namespace Abblix.AuthZen;

/// <summary>The Action Search request (section 8.6.1): which actions may the subject perform on the resource.</summary>
public sealed record ActionSearchRequest
{
    /// <summary>Whose actions are searched.</summary>
    public AuthZenEntity? Subject { get; init; }

    /// <summary>The resource the actions would touch.</summary>
    public AuthZenEntity? Resource { get; init; }

    /// <summary>The environment of the search, kept as sent for the decision point.</summary>
    public JsonElement? Context { get; init; }

    /// <summary>The page asked for; absent means the whole set.</summary>
    public AuthZenPage? Page { get; init; }
}
