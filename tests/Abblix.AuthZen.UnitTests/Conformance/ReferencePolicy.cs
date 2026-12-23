// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Text.Json;
using System.Text.Json.Nodes;
using Abblix.AuthZen;
using Abblix.AuthZen.Server;

namespace Abblix.AuthZen.UnitTests.Conformance;

// The rights every conformance check assumes: Alice reads both documents and edits the first, Bob reads the first.
internal sealed class ReferencePolicy : IPolicyDecisionPoint, ISubjectSearch, IResourceSearch, IActionSearch
{
    private static readonly (string Subject, string Action, string Resource)[] Rights =
    [
        ("alice@example.com", "can_read", "1"),
        ("alice@example.com", "can_edit", "1"),
        ("alice@example.com", "can_read", "2"),
        ("bob@example.com", "can_read", "1"),
    ];

    public ValueTask<PdpRefusal?> ScreenAsync(AuthZenQuestion question, CancellationToken cancellationToken) => default;

    public ValueTask<PdpRefusal?> ScreenAsync(SubjectSearchQuestion question, CancellationToken cancellationToken) => default;

    public ValueTask<PdpRefusal?> ScreenAsync(ResourceSearchQuestion question, CancellationToken cancellationToken) => default;

    public ValueTask<PdpRefusal?> ScreenAsync(ActionSearchQuestion question, CancellationToken cancellationToken) => default;

    // What reached the policy travels back in the context, so a check sees that nothing was lost on the way.
    public Task<AuthZenDecision> EvaluateAsync(
        AuthZenQuestion question, ActionName action, CancellationToken cancellationToken)
        => question.Resource.Id switch
        {
            "failing" => throw new InvalidOperationException("The policy failed."),
            "unknown" => Task.FromResult(new AuthZenDecision { Decision = false }),
            _ => Task.FromResult(Decide(question, action)),
        };

    private static AuthZenDecision Decide(AuthZenQuestion question, ActionName action)
        => new()
        {
            Decision = Rights.Contains((question.Subject.Id, action.Name, question.Resource.Id)),
            Context = new JsonObject
            {
                ["resource"] = question.Resource.Id,
                ["received"] = new JsonArray(
                    Node(question.Subject.Properties), Node(action.Properties), Node(question.Resource.Properties),
                    Node(question.Context)),
            },
        };

    public Task<ActionSearchAnswer> SearchAsync(ActionSearchQuestion question, CancellationToken cancellationToken)
        => Task.FromResult(new ActionSearchAnswer(
            [.. Rights.Where(right => right.Subject == question.Subject.Id && right.Resource == question.Resource.Id)
                .Select(right => new AuthZenAction { Name = right.Action })],
            Context: null));

    public Task<ResourceSearchAnswer> SearchAsync(ResourceSearchQuestion question, CancellationToken cancellationToken)
        => Task.FromResult(new ResourceSearchAnswer(
            [.. Rights.Where(right => right.Subject == question.Subject.Id && right.Action == question.Action.Name)
                .Select(right => new AuthZenEntity { Type = question.ResourceType, Id = right.Resource })],
            Context: null));

    public Task<SubjectSearchAnswer> SearchAsync(SubjectSearchQuestion question, CancellationToken cancellationToken)
        => Task.FromResult(new SubjectSearchAnswer(
            [.. Rights.Where(right => right.Action == question.Action.Name && right.Resource == question.Resource.Id)
                .Select(right => new AuthZenEntity { Type = question.SubjectType, Id = right.Subject })],
            Context: null));

    private static JsonNode? Node(JsonElement? element) => element is { } present ? JsonNode.Parse(present.GetRawText()) : null;
}
