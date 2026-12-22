// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Text.Json.Serialization;

namespace Abblix.AuthZen;

/// <summary>
/// The Policy Decision Point metadata (section 9.1): who this decision point is and where its APIs are.
/// </summary>
/// <remarks>
/// Only the endpoints that exist are named, and the specification makes that the signal: "the absence
/// of any of these parameters is sufficient for the PEP to determine that the PDP is not capable"
/// (section 9.1.1). A search this library does not serve is therefore null here and ABSENT on the
/// wire, and the absence is this record's own doing rather than a serializer setting of the host's:
/// a host writing nulls would otherwise publish a document whose signal the specification describes
/// as absence.
/// </remarks>
/// <param name="PolicyDecisionPoint">
/// The identifier the metadata was fetched under - the <c>https</c> URL a caller inserts the well-known
/// path into, and the value it MUST find equal here (section 9.2.3).
/// </param>
/// <param name="AccessEvaluationEndpoint">Where the single evaluation is served.</param>
/// <param name="AccessEvaluationsEndpoint">Where the batch is served; null, and absent on the wire, when it is not.</param>
/// <param name="SearchSubjectEndpoint">Where the subject search is served; null, and absent on the wire, when it is not.</param>
/// <param name="SearchResourceEndpoint">Where the resource search is served; null, and absent on the wire, when it is not.</param>
/// <param name="SearchActionEndpoint">Where the action search is served; null, and absent on the wire, when it is not.</param>
/// <param name="Capabilities">
/// The registered URNs of what else the decision point can do (section 9.1.2); null, and absent on the wire, when
/// there is nothing to name. Whether an API is served is said by its endpoint, never here.
/// </param>
/// <param name="SignedMetadata">
/// The same metadata as the claims of a signed JWT (section 9.1.3); null, and absent on the wire, when it is not signed.
/// </param>
public sealed record AuthZenMetadata(
    [property: JsonPropertyName("policy_decision_point")] string PolicyDecisionPoint,
    [property: JsonPropertyName("access_evaluation_endpoint")] string AccessEvaluationEndpoint,
    [property: JsonPropertyName("access_evaluations_endpoint")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? AccessEvaluationsEndpoint = null,
    [property: JsonPropertyName("search_subject_endpoint")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? SearchSubjectEndpoint = null,
    [property: JsonPropertyName("search_resource_endpoint")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? SearchResourceEndpoint = null,
    [property: JsonPropertyName("search_action_endpoint")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? SearchActionEndpoint = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    IReadOnlyList<string>? Capabilities = null,
    [property: JsonPropertyName("signed_metadata")]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? SignedMetadata = null);
