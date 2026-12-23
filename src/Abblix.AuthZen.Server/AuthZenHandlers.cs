// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;

namespace Abblix.AuthZen.Server;

/// <summary>The route handlers of the HTTPS binding (section 10.1), over whatever decision point is registered.</summary>
internal static class AuthZenHandlers
{
    /// <summary>The key the example of section 7.1.2.1 names the end of a batch under; no section requires it.</summary>
    private const string ReasonKey = "reason";

    /// <summary>Section 6: one decision.</summary>
    internal static async Task<IResult> EvaluateAsync(
        RequestBody<AccessEvaluationRequest> body,
        HttpContext context,
        IPolicyDecisionPoint decisionPoint,
        CancellationToken cancellationToken)
        => body.TryGet(out var request, out var refusal)
            ? await EvaluateAsync(request, context, decisionPoint, cancellationToken)
            : refusal;

    private static async Task<IResult> EvaluateAsync(
        AccessEvaluationRequest request,
        HttpContext context,
        IPolicyDecisionPoint decisionPoint,
        CancellationToken cancellationToken)
    {
        if (!AuthZenBinding.AreObjects(
                out var refusal,
                subject: request.Subject,
                resource: request.Resource,
                action: request.Action,
                context: request.Context)
            || !AuthZenBinding.TryBind(context.User, request.Subject, request.Resource, request.Context, out var question, out refusal)
            || !AuthZenBinding.TryBindAction(request.Action, out var action, out refusal))
        {
            return refusal;
        }

        if (await decisionPoint.ScreenAsync(question, cancellationToken) is { } refused)
            return AuthZenBinding.Refuse(refused);

        return AuthZenBinding.Answer(await decisionPoint.EvaluateAsync(question, action, cancellationToken));
    }

    /// <summary>
    /// Section 7: a batch of decisions, each item filled in from the top-level entities where it says
    /// nothing of its own (7.1.1), run under the semantic the caller named (7.1.2.1).
    /// </summary>
    /// <remarks>
    /// The whole batch is bound and screened BEFORE anything is decided: a malformed item refuses the
    /// payload, and so does an item the decision point will not consider, so a refusal never leaves the
    /// decisions before it drawn and recorded. What the decision point does with the questions that
    /// remain - reading one resource once for every item naming it, say - is its own.
    /// </remarks>
    internal static async Task<IResult> EvaluateManyAsync(
        RequestBody<AccessEvaluationsRequest> body,
        HttpContext context,
        IPolicyDecisionPoint decisionPoint,
        IOptions<AuthZenServerOptions> options,
        CancellationToken cancellationToken)
        => body.TryGet(out var request, out var refusal)
            ? await EvaluateManyAsync(request, context, decisionPoint, options.Value.MaxEvaluations, cancellationToken)
            : refusal;

    private static async Task<IResult> EvaluateManyAsync(
        AccessEvaluationsRequest request,
        HttpContext context,
        IPolicyDecisionPoint decisionPoint,
        int ceiling,
        CancellationToken cancellationToken)
    {
        // An unsupported mode must also fail on an empty batch.
        var semantic = request.Options?.EvaluationsSemantic ?? AuthZenSemantics.ExecuteAll;
        if (semantic is not (AuthZenSemantics.ExecuteAll or AuthZenSemantics.DenyOnFirstDeny or AuthZenSemantics.PermitOnFirstPermit))
        {
            return AuthZenBinding.BadRequest(
                $"'options.evaluations_semantic' must be one of {AuthZenSemantics.ExecuteAll}, "
                + $"{AuthZenSemantics.DenyOnFirstDeny} or {AuthZenSemantics.PermitOnFirstPermit}.");
        }

        if (request.Evaluations is not { Count: > 0 } items)
        {
            // AuthZEN 7.1 requires the single response shape even for an empty batch.
            var single = new AccessEvaluationRequest
            {
                Subject = request.Subject,
                Resource = request.Resource,
                Action = request.Action,
                Context = request.Context,
            };

            return await EvaluateAsync(single, context, decisionPoint, cancellationToken);
        }

        if (items.Count > ceiling)
        {
            return AuthZenBinding.BadRequest(
                $"'evaluations' carries {items.Count} items; this decision point answers at most {ceiling} in one request.");
        }

        if (!AuthZenBinding.TryBindAll(context.User, request, items, out var questions, out var refusal))
            return refusal;

        foreach (var (question, _) in questions)
        {
            if (await decisionPoint.ScreenAsync(question, cancellationToken) is { } refused)
                return AuthZenBinding.Refuse(refused);
        }

        return AuthZenBinding.Answer(new AccessEvaluationsResponse
        {
            Evaluations = await EvaluateInOrderAsync(questions, semantic, decisionPoint, cancellationToken),
        });
    }

    /// <summary>Section 9.1: who this decision point is and where its APIs are.</summary>
    internal static async Task<IResult> DescribeAsync(
        HttpContext context, MetadataDocument document, IOptions<AuthZenServerOptions> options)
    {
        // Section 9.2: the path of the identifier follows the well-known one, and no other address has a document.
        if (context.Request.Path != new PathString(AuthZenPaths.Metadata).Add(options.Value.IdentifierPath))
            return Results.Text("No decision point has its metadata here.", statusCode: StatusCodes.Status404NotFound);

        context.Response.GetTypedHeaders().CacheControl = new() { MaxAge = options.Value.MetadataLifetime };
        return AuthZenBinding.Answer(await document.ReadAsync());
    }

    /// <summary>Evaluates screened questions in order, up to the decision the semantic stops at.</summary>
    private static async Task<IReadOnlyList<AuthZenDecision>> EvaluateInOrderAsync(
        IReadOnlyList<(AuthZenQuestion Question, ActionName Action)> questions,
        string semantic,
        IPolicyDecisionPoint decisionPoint,
        CancellationToken cancellationToken)
    {
        var answered = new List<AuthZenDecision>(questions.Count);
        foreach (var (question, action) in questions)
        {
            var decision = await decisionPoint.EvaluateAsync(question, action, cancellationToken);

            var stops = semantic switch
            {
                AuthZenSemantics.DenyOnFirstDeny => !decision.Decision,
                AuthZenSemantics.PermitOnFirstPermit => decision.Decision,
                AuthZenSemantics.ExecuteAll => false,
                _ => throw new InvalidOperationException($"Unhandled evaluations semantic '{semantic}'."),
            };

            if (!stops)
            {
                answered.Add(decision);
                continue;
            }

            // The policy may hand out one decision to many callers, so the note goes on a copy, and a reason of the
            // policy's own stays.
            var stopping = decision.Context?.DeepClone().AsObject() ?? [];
            if (!stopping.ContainsKey(ReasonKey))
                stopping[ReasonKey] = semantic;

            answered.Add(decision with { Context = stopping });
            break;
        }

        return answered;
    }
}
