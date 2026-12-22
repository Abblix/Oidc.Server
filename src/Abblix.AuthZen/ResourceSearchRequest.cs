// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Text.Json;

namespace Abblix.AuthZen;

/// <summary>The Resource Search request (section 8.5.1): on which resources may the subject perform the action.</summary>
public sealed record ResourceSearchRequest
{
    /// <summary>Whose resources are searched.</summary>
    public AuthZenEntity? Subject { get; init; }

    /// <summary>The action the subject must be permitted.</summary>
    public AuthZenAction? Action { get; init; }

    /// <summary>The type of resource searched; an identifier, if sent, is ignored.</summary>
    public AuthZenEntity? Resource { get; init; }

    /// <summary>The environment of the search, kept as sent for the decision point.</summary>
    public JsonElement? Context { get; init; }

    /// <summary>The page asked for; absent means the whole set.</summary>
    public AuthZenPage? Page { get; init; }
}
