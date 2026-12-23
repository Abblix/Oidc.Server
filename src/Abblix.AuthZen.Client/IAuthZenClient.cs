// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

namespace Abblix.AuthZen.Client;

/// <summary>The enforcement point's side of the AuthZEN Authorization API 1.0.</summary>
/// <remarks>
/// <para>
/// Every method takes what this call alone carries: the request identifier and the credential. The client holds no state
/// of a call, so one instance serves them all.
/// </para>
/// <para>
/// A request is checked before anything is sent, and the <see cref="ArgumentException"/> names the member. It is
/// refused when it lacks a subject, resource or action, or their type, identifier or name, a blank one being
/// missing; a searched entity needs only its type (sections 8.4.1 and 8.5.1). It is refused too when properties or a
/// context are not a JSON object, when it names an evaluations semantic other than those of section 7.1.2.1 or a
/// negative page limit (section 8.2.1), or when it carries an unpaired surrogate or a repeated member name (section
/// 11.5). In a batch each item is judged with the defaults applied (section 7.1.1).
/// </para>
/// <para>
/// A search returns one page. While <see cref="AuthZenPageResult.NextToken"/> is not empty, the next page is asked
/// for by the same request with that token in <see cref="AuthZenPage.Token"/> and nothing else changed (section 8.2).
/// </para>
/// </remarks>
/// <exception cref="Exception">
/// What the host's own HTTP message handlers throw passes through, except an <see cref="HttpRequestException"/> or
/// a cancellation the caller did not ask for, which become outcomes.
/// </exception>
public interface IAuthZenClient
{
    /// <summary>Access Evaluation (section 6): may the subject perform the action on the resource.</summary>
    /// <exception cref="ArgumentException">The request cannot be sent.</exception>
    Task<AuthZenOutcome<AuthZenDecision>> EvaluateAsync(
        AccessEvaluationRequest request, AuthZenCallOptions? options = null, CancellationToken cancellationToken = default);

    /// <summary>
    /// Access Evaluations (section 7): the decisions in the order of the request. A semantic that stops early may
    /// answer fewer, and the last of them is then the one that stopped the batch; an answer that goes on past that
    /// one is <see cref="AuthZenMalformed"/>.
    /// </summary>
    /// <exception cref="ArgumentException">
    /// The request cannot be sent, or the batch is empty: section 7.1 has it answered as a single evaluation.
    /// </exception>
    Task<AuthZenOutcome<AccessEvaluationsResponse>> EvaluateManyAsync(
        AccessEvaluationsRequest request, AuthZenCallOptions? options = null, CancellationToken cancellationToken = default);

    /// <summary>Subject Search (section 8.4): who may perform the action on the resource.</summary>
    /// <exception cref="ArgumentException">The request cannot be sent.</exception>
    Task<AuthZenOutcome<SubjectSearchResponse>> SearchSubjectsAsync(
        SubjectSearchRequest request, AuthZenCallOptions? options = null, CancellationToken cancellationToken = default);

    /// <summary>Resource Search (section 8.5): on which resources the subject may perform the action.</summary>
    /// <exception cref="ArgumentException">The request cannot be sent.</exception>
    Task<AuthZenOutcome<ResourceSearchResponse>> SearchResourcesAsync(
        ResourceSearchRequest request, AuthZenCallOptions? options = null, CancellationToken cancellationToken = default);

    /// <summary>Action Search (section 8.6): which actions the subject may perform on the resource.</summary>
    /// <exception cref="ArgumentException">The request cannot be sent.</exception>
    Task<AuthZenOutcome<ActionSearchResponse>> SearchActionsAsync(
        ActionSearchRequest request, AuthZenCallOptions? options = null, CancellationToken cancellationToken = default);
}
