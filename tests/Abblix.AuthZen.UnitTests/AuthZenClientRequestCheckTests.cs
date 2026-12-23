// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Text.Json;
using Abblix.AuthZen;
using Abblix.AuthZen.Client;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Abblix.AuthZen.UnitTests;

// What the specification says cannot be sent is refused before anything leaves the application.
public sealed class AuthZenClientRequestCheckTests
{
    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    private static AuthZenEntity User => new() { Type = "user", Id = "alice" };

    private static AuthZenEntity Document => new() { Type = "document", Id = "1" };

    private static AuthZenAction Read => new() { Name = "can_read" };

    private static AccessEvaluationRequest Complete => new() { Subject = User, Action = Read, Resource = Document };

    private static JsonElement Parse(string json) => JsonDocument.Parse(json).RootElement;

    private static readonly Dictionary<string, (string Member, Func<IAuthZenClient, Task> Ask)> Refused = new()
    {
        ["evaluation: no subject"] = ("subject", Evaluate(Complete with { Subject = null })),
        ["evaluation: no subject type"] = ("subject.type", Evaluate(Complete with { Subject = new() { Id = "alice" } })),
        ["evaluation: empty subject id"] = ("subject.id", Evaluate(Complete with { Subject = User with { Id = "" } })),
        ["evaluation: no resource"] = ("resource", Evaluate(Complete with { Resource = null })),
        ["evaluation: no resource id"] = ("resource.id", Evaluate(Complete with { Resource = new() { Type = "document" } })),
        ["evaluation: no action"] = ("action", Evaluate(Complete with { Action = null })),
        ["evaluation: blank action name"] = ("action.name", Evaluate(Complete with { Action = new() { Name = " " } })),
        ["batch: item without a subject anywhere"] = ("evaluations[1].subject", Batch(new()
        {
            Action = Read, Resource = Document, Evaluations = [new() { Subject = User }, new()],
        })),
        ["batch: item without a resource id"] = ("evaluations[0].resource.id", Batch(new()
        {
            Subject = User, Action = Read, Resource = Document, Evaluations = [new() { Resource = new() { Type = "document" } }],
        })),
        ["batch: default without an action name"] = ("evaluations[0].action.name", Batch(new()
        {
            Subject = User, Resource = Document, Action = new(), Evaluations = [new()],
        })),
        ["batch: null item"] = ("evaluations[0]", Batch(new() { Evaluations = [null!] })),
        ["subject search: no subject type"] = ("subject.type", Subjects(new() { Subject = new(), Action = Read, Resource = Document })),
        ["subject search: no action"] = ("action", Subjects(new() { Subject = new() { Type = "user" }, Resource = Document })),
        ["subject search: no resource id"] = ("resource.id", Subjects(new()
        {
            Subject = new() { Type = "user" }, Action = Read, Resource = new() { Type = "document" },
        })),
        ["resource search: no subject id"] = ("subject.id", Resources(new()
        {
            Subject = new() { Type = "user" }, Action = Read, Resource = new() { Type = "document" },
        })),
        ["resource search: no action name"] = ("action.name", Resources(new()
        {
            Subject = User, Action = new(), Resource = new() { Type = "document" },
        })),
        ["resource search: no resource type"] = ("resource.type", Resources(new() { Subject = User, Action = Read, Resource = new() })),
        ["action search: no subject"] = ("subject", Actions(new() { Resource = Document })),
        ["action search: no resource id"] = ("resource.id", Actions(new() { Subject = User, Resource = new() { Type = "document" } })),

        ["evaluation: blank subject type"] = ("subject.type", Evaluate(Complete with { Subject = User with { Type = " " } })),
        ["evaluation: blank resource id"] = ("resource.id", Evaluate(Complete with { Resource = Document with { Id = "\t" } })),
        ["resource search: blank searched type"] = ("resource.type", Resources(new()
        {
            Subject = User, Action = Read, Resource = new() { Type = "  " },
        })),
        ["batch semantic misspelt"] = ("options.evaluations_semantic", Batch(new()
        {
            Evaluations = [Complete], Options = new() { EvaluationsSemantic = "deny_on_first_denial" },
        })),
        ["batch semantic empty"] = ("options.evaluations_semantic", Batch(new()
        {
            Evaluations = [Complete], Options = new() { EvaluationsSemantic = "" },
        })),
        ["subject search: negative limit"] = ("page.limit", Subjects(new()
        {
            Subject = new() { Type = "user" }, Action = Read, Resource = Document, Page = new() { Limit = -1 },
        })),
        ["resource search: negative limit"] = ("page.limit", Resources(new()
        {
            Subject = User, Action = Read, Resource = new() { Type = "document" }, Page = new() { Limit = -1 },
        })),
        ["action search: negative limit"] = ("page.limit", Actions(new()
        {
            Subject = User, Resource = Document, Page = new() { Limit = int.MinValue },
        })),

        ["context is a number"] = ("context", Evaluate(Complete with { Context = Parse("5") })),
        ["context is null"] = ("context", Evaluate(Complete with { Context = Parse("null") })),
        ["context is undefined"] = ("context", Evaluate(Complete with { Context = default(JsonElement) })),
        ["subject properties is a string"] = ("subject.properties", Evaluate(Complete with { Subject = User with { Properties = Parse("\"x\"") } })),
        ["resource properties is an array"] = ("resource.properties", Evaluate(Complete with { Resource = Document with { Properties = Parse("[1]") } })),
        ["action properties is a boolean"] = ("action.properties", Evaluate(Complete with { Action = Read with { Properties = Parse("true") } })),
        ["batch default context is a string"] = ("context", Batch(new()
        {
            Context = Parse("\"x\""), Evaluations = [Complete with { Context = Parse("{}") }],
        })),
        ["batch default subject properties is a string"] = ("subject.properties", Batch(new()
        {
            Subject = User with { Properties = Parse("\"x\"") }, Evaluations = [Complete],
        })),
        ["batch item context is a number"] = ("evaluations[0].context", Batch(new() { Evaluations = [Complete with { Context = Parse("1") }] })),
        ["searched subject properties is a number"] = ("subject.properties", Subjects(new()
        {
            Subject = new() { Type = "user", Properties = Parse("1") }, Action = Read, Resource = Document,
        })),
        ["resource search context is an array"] = ("context", Resources(new()
        {
            Subject = User, Action = Read, Resource = new() { Type = "document" }, Context = Parse("[]"),
        })),
        ["page properties is a string"] = ("page.properties", Actions(new()
        {
            Subject = User, Resource = Document, Page = new() { Properties = Parse("\"x\"") },
        })),

        ["subject id with an unpaired surrogate"] = ("subject.id", Evaluate(Complete with { Subject = User with { Id = "al\ud800ice" } })),
        ["resource type with a lone low surrogate"] = ("resource.type", Evaluate(Complete with { Resource = Document with { Type = "doc\udc00" } })),
        ["action name ending in a high surrogate"] = ("action.name", Evaluate(Complete with { Action = new() { Name = "read\ud800" } })),
        ["batch semantic with a surrogate"] = ("options.evaluations_semantic", Batch(new()
        {
            Evaluations = [Complete], Options = new() { EvaluationsSemantic = "x\ud800" },
        })),
        ["page token with a surrogate"] = ("page.token", Actions(new()
        {
            Subject = User, Resource = Document, Page = new() { Token = "t\ud800" },
        })),
        ["context string with a surrogate"] = ("context", Evaluate(Complete with { Context = Parse("""{"a": "\ud800"}""") })),
        ["context member name with a surrogate"] = ("context", Evaluate(Complete with { Context = Parse("""{"\ud800": 1}""") })),
        ["properties nested string with a surrogate"] = ("subject.properties", Evaluate(Complete with
        {
            Subject = User with { Properties = Parse("""{"a": [{"b": "\udfff"}]}""") },
        })),
        ["context repeats a name"] = ("context", Evaluate(Complete with { Context = Parse("""{"a": 1, "a": 2}""") })),
        ["context repeats a name after unescaping"] = ("context", Evaluate(Complete with { Context = Parse("""{"a": 1, "\u0061": 2}""") })),
        ["properties repeat a nested name"] = ("action.properties", Evaluate(Complete with
        {
            Action = Read with { Properties = Parse("""{"a": [{"b": 1, "b": 2}]}""") },
        })),
        ["page properties repeat a name"] = ("page.properties", Actions(new()
        {
            Subject = User, Resource = Document, Page = new() { Properties = Parse("""{"a": 1, "a": 2}""") },
        })),
    };

    public static TheoryData<string> RefusedCases() => [.. Refused.Keys];

    [Theory]
    [MemberData(nameof(RefusedCases))]
    public async Task RequestThatCannotBeSent_IsRefused_NamingTheMember(string name)
    {
        var (member, ask) = Refused[name];
        var server = new ScriptedDecisionPoint();

        var refused = await Assert.ThrowsAsync<ArgumentException>(() => ask(server.Client()));

        Assert.Equal("request", refused.ParamName);
        Assert.Contains($"'{member}'", refused.Message, StringComparison.Ordinal);
        Assert.Empty(server.Received);
    }

    [Fact]
    public async Task RequestThatCannotBeSent_ReadsNoMetadata()
    {
        var server = new ScriptedDecisionPoint();
        await using var services = server.Services(options => options.PolicyDecisionPoint = "https://pdp.example.com");
        var client = services.GetRequiredService<IAuthZenClient>();

        await Assert.ThrowsAsync<ArgumentException>(() => client.EvaluateAsync(new(), cancellationToken: Cancellation));

        Assert.Empty(server.Received);
    }

    [Fact]
    public async Task EveryAllowedShape_IsSent()
    {
        var server = new ScriptedDecisionPoint().Answers("""{"evaluations": [{"decision": true}, {"decision": true}]}""");

        var outcome = await server.Client().EvaluateManyAsync(
            new AccessEvaluationsRequest
            {
                // A default no item uses is not judged for what it lacks: nothing is evaluated with it.
                Subject = new AuthZenEntity { Type = "user" },
                Action = Read,
                Context = Parse("""{"nothing": null, "big": 1e400, "emoji": "\ud83d\ude00", "list": [{"a": 1}, {"a": 2}], "a": 1, "A": 2}"""),
                Evaluations =
                [
                    new() { Subject = User with { Id = "\ud83d\ude00" }, Resource = Document },
                    new() { Subject = User, Resource = Document with { Properties = Parse("{}") } },
                ],
            },
            cancellationToken: Cancellation);

        Assert.IsType<AuthZenOutcome<AccessEvaluationsResponse>.Answered>(outcome.Value);
        var body = Assert.Single(server.Received).Body;
        Assert.Contains("1e400", body, StringComparison.Ordinal);
        Assert.Contains("\"nothing\":null", body, StringComparison.Ordinal);
    }

    // A limit of zero asks for none (section 8.2.1), which a decision point can answer.
    [Fact]
    public async Task ZeroLimit_IsSent()
    {
        var server = new ScriptedDecisionPoint().Answers("""{"results": []}""");

        await server.Client().SearchActionsAsync(
            new() { Subject = User, Resource = Document, Page = new() { Limit = 0 } }, cancellationToken: Cancellation);

        Assert.Contains("\"limit\":0", Assert.Single(server.Received).Body, StringComparison.Ordinal);
    }

    private static Func<IAuthZenClient, Task> Evaluate(AccessEvaluationRequest request)
        => client => client.EvaluateAsync(request, cancellationToken: Cancellation);

    private static Func<IAuthZenClient, Task> Batch(AccessEvaluationsRequest request)
        => client => client.EvaluateManyAsync(request, cancellationToken: Cancellation);

    private static Func<IAuthZenClient, Task> Subjects(SubjectSearchRequest request)
        => client => client.SearchSubjectsAsync(request, cancellationToken: Cancellation);

    private static Func<IAuthZenClient, Task> Resources(ResourceSearchRequest request)
        => client => client.SearchResourcesAsync(request, cancellationToken: Cancellation);

    private static Func<IAuthZenClient, Task> Actions(ActionSearchRequest request)
        => client => client.SearchActionsAsync(request, cancellationToken: Cancellation);
}
