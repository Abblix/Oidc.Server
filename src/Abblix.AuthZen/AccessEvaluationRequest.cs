// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Text.Json;

namespace Abblix.AuthZen;

/// <summary>The Access Evaluation request (section 6.1): may the subject do the action on the resource.</summary>
public sealed record AccessEvaluationRequest
{
    /// <summary>Who would act.</summary>
    public AuthZenEntity? Subject { get; init; }

    /// <summary>What the action would touch.</summary>
    public AuthZenEntity? Resource { get; init; }

    /// <summary>What the subject would do.</summary>
    public AuthZenAction? Action { get; init; }

    /// <summary>The environment of the request (section 5.4), kept as sent for the decision point.</summary>
    public JsonElement? Context { get; init; }
}
