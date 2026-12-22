// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Text.Json.Serialization;

namespace Abblix.AuthZen;

/// <summary>How a batch is to be run (section 7.1.2).</summary>
public sealed record AuthZenEvaluationsOptions
{
    /// <summary>One of <see cref="AuthZenSemantics"/>; absent means <see cref="AuthZenSemantics.ExecuteAll"/>.</summary>
    [JsonPropertyName("evaluations_semantic")]
    public string? EvaluationsSemantic { get; init; }
}
