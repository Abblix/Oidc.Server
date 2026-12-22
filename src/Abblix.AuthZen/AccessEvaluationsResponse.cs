// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

namespace Abblix.AuthZen;

/// <summary>
/// The Access Evaluations response (section 7.2): one decision per evaluation answered, in request order.
/// </summary>
public sealed record AccessEvaluationsResponse
{
    /// <summary>
    /// One decision per evaluation answered, in request order. Under a semantic that stops early the list
    /// ends with the decision that stopped the batch, so it can be shorter than the request.
    /// </summary>
    public required IReadOnlyList<AuthZenDecision> Evaluations { get; init; }
}
