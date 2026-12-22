// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Text.Json;

namespace Abblix.AuthZen;

/// <summary>
/// The Access Evaluations request (section 7.1): a batch of evaluations, with the top-level entities
/// as defaults for whatever an item leaves out (section 7.1.1).
/// </summary>
public sealed record AccessEvaluationsRequest
{
    /// <summary>The subject of every evaluation that names none of its own.</summary>
    public AuthZenEntity? Subject { get; init; }

    /// <summary>The resource of every evaluation that names none of its own.</summary>
    public AuthZenEntity? Resource { get; init; }

    /// <summary>The action of every evaluation that names none of its own.</summary>
    public AuthZenAction? Action { get; init; }

    /// <summary>The context of every evaluation that carries none of its own.</summary>
    public JsonElement? Context { get; init; }

    /// <summary>
    /// The evaluations of the batch, answered in this order. With none listed, the top-level subject,
    /// resource, action and context are themselves the one evaluation, answered as a single decision.
    /// </summary>
    public IReadOnlyList<AccessEvaluationRequest>? Evaluations { get; init; }

    /// <summary>How the batch is run; absent means every evaluation is answered.</summary>
    public AuthZenEvaluationsOptions? Options { get; init; }
}
