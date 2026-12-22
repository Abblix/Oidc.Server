// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

namespace Abblix.AuthZen.Server;

/// <summary>
/// The decision point behind the wire: the one thing a host supplies, and the only place that knows
/// what a subject type, a resource type or an action name means.
/// </summary>
/// <remarks>
/// <para>
/// The library binds the request - every REQUIRED key present, defaults filled in for a batch, the
/// page well formed - and asks this in two steps. <see cref="ScreenAsync"/> is asked about every
/// question of a request BEFORE any decision is drawn, so that a request this decision point will not
/// consider at all - a subject other than the caller, a resource type it does not know - is refused
/// whole, as a transport error, with nothing decided and nothing recorded for the questions before it.
/// Only a question that passed screening reaches <see cref="EvaluateAsync"/> or
/// <see cref="SearchActionsAsync"/>.
/// </para>
/// <para>
/// Resolved from the request's service scope, so an implementation may keep per-request state - a
/// batch naming one resource many times can read it once.
/// </para>
/// </remarks>
public interface IPolicyDecisionPoint
{
    /// <summary>
    /// Refuses a question this decision point will not consider, or admits it with <see langword="null"/>.
    /// </summary>
    /// <remarks>
    /// A refusal here is a status code and an error message string, the transport binding's shape for
    /// "the request is wrong" (section 10.1.2) - as opposed to a decision, which is always a 200. Which
    /// questions to refuse is policy: a decision point that answers about anybody admits everything.
    /// </remarks>
    ValueTask<PdpRefusal?> ScreenAsync(AuthZenQuestion question, CancellationToken cancellationToken);

    /// <summary>One decision (section 6): may the subject perform the action on the resource.</summary>
    Task<AuthZenDecision> EvaluateAsync(
        AuthZenQuestion question, ActionName action, CancellationToken cancellationToken);

    /// <summary>Every action the subject may perform on the resource (section 8.6), unpaged.</summary>
    /// <remarks>Pagination is the library's: it slices what this returns, so the answer is the whole set.</remarks>
    Task<ActionSearchAnswer> SearchActionsAsync(AuthZenQuestion question, CancellationToken cancellationToken);

    /// <summary>Refuses a resource search this decision point will not consider, or admits it with <see langword="null"/>.</summary>
    ValueTask<PdpRefusal?> ScreenResourceSearchAsync(ResourceSearchQuestion question, CancellationToken cancellationToken);

    /// <summary>Every resource of the type on which the subject may perform the action (section 8.5); the library pages it.</summary>
    Task<ResourceSearchAnswer> SearchResourcesAsync(
        ResourceSearchQuestion question, CancellationToken cancellationToken);
}
