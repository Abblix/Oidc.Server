// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Net;
using System.Text;
using Abblix.AuthZen;
using Abblix.AuthZen.Client;
using Xunit;

namespace Abblix.AuthZen.UnitTests;

public sealed class AuthZenClientAnswerCheckTests
{
    private const string Permitted = """{"decision": true}""";

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    private static AccessEvaluationRequest Evaluation => new()
    {
        Subject = new() { Type = "user", Id = "alice" },
        Action = new() { Name = "can_read" },
        Resource = new() { Type = "document", Id = "1" },
    };

    [Theory]
    [InlineData("\"text\"")]
    [InlineData("5")]
    [InlineData("[]")]
    public async Task ResultWhosePropertiesAreNoObject_IsMalformed(string properties)
    {
        var server = new ScriptedDecisionPoint()
            .Answers($$"""{"results": [{"type": "user", "id": "bob", "properties": {{properties}}}]}""")
            .Answers($$"""{"results": [{"type": "document", "id": "1", "properties": {{properties}}}]}""")
            .Answers($$"""{"results": [{"name": "can_read", "properties": {{properties}}}]}""");
        var client = server.Client();

        var subjects = await client.SearchSubjectsAsync(
            new() { Subject = new() { Type = "user" }, Action = Evaluation.Action, Resource = Evaluation.Resource },
            cancellationToken: Cancellation);
        var resources = await client.SearchResourcesAsync(
            new() { Subject = Evaluation.Subject, Action = Evaluation.Action, Resource = new() { Type = "document" } },
            cancellationToken: Cancellation);
        var actions = await client.SearchActionsAsync(
            new() { Subject = Evaluation.Subject, Resource = Evaluation.Resource }, cancellationToken: Cancellation);

        Assert.IsType<AuthZenMalformed>(subjects.Value);
        Assert.IsType<AuthZenMalformed>(resources.Value);
        Assert.IsType<AuthZenMalformed>(actions.Value);
    }

    [Fact]
    public async Task ResultsWhosePropertiesAreObjectsOrAbsent_AreAnswered()
    {
        var server = new ScriptedDecisionPoint().Answers(
            """{"results": [{"name": "a", "properties": {}}, {"name": "b", "properties": null}, {"name": "c"}]}""");

        var outcome = await server.Client().SearchActionsAsync(
            new() { Subject = Evaluation.Subject, Resource = Evaluation.Resource }, cancellationToken: Cancellation);

        Assert.IsType<AuthZenOutcome<ActionSearchResponse>.Answered>(outcome.Value);
    }

    [Fact]
    public async Task DecisionBehindAByteOrderMark_IsRead()
    {
        var server = new ScriptedDecisionPoint().Does(_ => Task.FromResult(Marked(Permitted)));

        var outcome = await server.Client().EvaluateAsync(Evaluation, cancellationToken: Cancellation);

        Assert.True(Assert.IsType<AuthZenOutcome<AuthZenDecision>.Answered>(outcome.Value).Answer.Decision);
    }

    // A batch asked to stop at an item, answered in full past it, does not answer what was asked.
    [Theory]
    [InlineData(AuthZenSemantics.DenyOnFirstDeny, false, true)]
    [InlineData(AuthZenSemantics.DenyOnFirstDeny, true, false, true)]
    [InlineData(AuthZenSemantics.DenyOnFirstDeny, false, false)]
    [InlineData(AuthZenSemantics.PermitOnFirstPermit, true, false)]
    [InlineData(AuthZenSemantics.PermitOnFirstPermit, false, true, true)]
    public async Task FullAnswerThatGoesPastTheStoppingItem_IsMalformed(string semantic, params bool[] decisions)
    {
        var outcome = await AskBatchAsync(semantic, decisions);

        Assert.IsType<AuthZenMalformed>(outcome.Value);
    }

    [Theory]
    [InlineData(null, false, true)]
    [InlineData(AuthZenSemantics.ExecuteAll, false, true)]
    [InlineData(AuthZenSemantics.DenyOnFirstDeny, true, true, false)]
    [InlineData(AuthZenSemantics.DenyOnFirstDeny, true, true)]
    [InlineData(AuthZenSemantics.PermitOnFirstPermit, false, false, true)]
    [InlineData(AuthZenSemantics.PermitOnFirstPermit, false, false)]
    public async Task FullAnswerThatStopsNowhereEarlier_IsAnswered(string? semantic, params bool[] decisions)
    {
        var outcome = await AskBatchAsync(semantic, decisions);

        Assert.IsType<AuthZenOutcome<AccessEvaluationsResponse>.Answered>(outcome.Value);
    }

    private static async Task<AuthZenOutcome<AccessEvaluationsResponse>> AskBatchAsync(string? semantic, bool[] decisions)
    {
        var answer = string.Join(',', decisions.Select(one => $$"""{"decision": {{(one ? "true" : "false")}}}"""));
        var server = new ScriptedDecisionPoint().Answers($$"""{"evaluations": [{{answer}}]}""");

        return await server.Client().EvaluateManyAsync(
            new AccessEvaluationsRequest
            {
                Evaluations = [.. decisions.Select(_ => Evaluation)],
                Options = semantic is null ? null : new() { EvaluationsSemantic = semantic },
            },
            cancellationToken: Cancellation);
    }

    private static HttpResponseMessage Marked(string json) => new(HttpStatusCode.OK)
    {
        Content = new ByteArrayContent([.. Encoding.UTF8.Preamble, .. Encoding.UTF8.GetBytes(json)]),
    };
}
