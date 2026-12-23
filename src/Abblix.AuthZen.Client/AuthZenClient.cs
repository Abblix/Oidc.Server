// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

namespace Abblix.AuthZen.Client;

internal sealed class AuthZenClient(AuthZenExchange exchange) : IAuthZenClient
{
    public Task<AuthZenOutcome<AuthZenDecision>> EvaluateAsync(
        AccessEvaluationRequest request, AuthZenCallOptions? options = null, CancellationToken cancellationToken = default)
    {
        Check(RequestDefect.Of(request), nameof(request));

        return exchange.SendAsync<AccessEvaluationRequest, AuthZenDecision>(
            endpoints => endpoints.Evaluation, request, options, _ => null, cancellationToken);
    }

    public Task<AuthZenOutcome<AccessEvaluationsResponse>> EvaluateManyAsync(
        AccessEvaluationsRequest request, AuthZenCallOptions? options = null, CancellationToken cancellationToken = default)
    {
        if (request.Evaluations is not { Count: > 0 } asked)
            throw new ArgumentException($"The batch is empty: ask it through {nameof(EvaluateAsync)}.", nameof(request));

        Check(RequestDefect.Of(request, asked), nameof(request));

        return exchange.SendAsync<AccessEvaluationsRequest, AccessEvaluationsResponse>(
            endpoints => endpoints.Evaluations,
            request,
            options,
            answer => AnswerDefect.Of(answer.Evaluations, asked.Count, request.Options?.EvaluationsSemantic),
            cancellationToken);
    }

    public Task<AuthZenOutcome<SubjectSearchResponse>> SearchSubjectsAsync(
        SubjectSearchRequest request, AuthZenCallOptions? options = null, CancellationToken cancellationToken = default)
    {
        Check(RequestDefect.Of(request), nameof(request));

        return exchange.SendAsync<SubjectSearchRequest, SubjectSearchResponse>(
            endpoints => endpoints.SearchSubject,
            request,
            options,
            answer => AnswerDefect.Of(answer.Results, request.Subject?.Type) ?? AnswerDefect.Of(answer.Page),
            cancellationToken);
    }

    public Task<AuthZenOutcome<ResourceSearchResponse>> SearchResourcesAsync(
        ResourceSearchRequest request, AuthZenCallOptions? options = null, CancellationToken cancellationToken = default)
    {
        Check(RequestDefect.Of(request), nameof(request));

        return exchange.SendAsync<ResourceSearchRequest, ResourceSearchResponse>(
            endpoints => endpoints.SearchResource,
            request,
            options,
            answer => AnswerDefect.Of(answer.Results, request.Resource?.Type) ?? AnswerDefect.Of(answer.Page),
            cancellationToken);
    }

    public Task<AuthZenOutcome<ActionSearchResponse>> SearchActionsAsync(
        ActionSearchRequest request, AuthZenCallOptions? options = null, CancellationToken cancellationToken = default)
    {
        Check(RequestDefect.Of(request), nameof(request));

        return exchange.SendAsync<ActionSearchRequest, ActionSearchResponse>(
            endpoints => endpoints.SearchAction,
            request,
            options,
            answer => AnswerDefect.Of(answer.Results) ?? AnswerDefect.Of(answer.Page),
            cancellationToken);
    }

    // Thrown before the endpoints are looked for, so nothing is sent at all.
    private static void Check(string? defect, string parameter)
    {
        if (defect is not null)
            throw new ArgumentException(defect, parameter);
    }
}
