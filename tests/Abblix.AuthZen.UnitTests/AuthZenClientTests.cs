// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using Abblix.AuthZen;
using Abblix.AuthZen.Client;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Xunit;

namespace Abblix.AuthZen.UnitTests;

public sealed class AuthZenClientTests
{
    private const string RequestId = "bfe9eb29-ab87-4ca3-be83-a1d5d8305716";

    private const string Denied = """{"decision": false}""";
    private const string Permitted = """{"decision": true}""";

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    private static AuthZenCallOptions Call => new() { RequestId = RequestId };

    [Fact]
    public async Task Evaluation_SendsEverythingGiven()
    {
        var server = new ScriptedDecisionPoint().Answers(Permitted, requestId: RequestId);

        await server.Client().EvaluateAsync(
            new AccessEvaluationRequest
            {
                Subject = Entity("user", "alice") with { Properties = Parse("""{"department": "Sales"}""") },
                Resource = Entity("document", "123") with { Properties = Parse("""{"owner": "bob"}""") },
                Action = new AuthZenAction { Name = "can_read", Properties = Parse("""{"method": "GET"}""") },
                Context = Parse("""{"time": "1985-10-26T01:22-07:00"}"""),
            },
            Call,
            Cancellation);

        var (address, contentType, requestId, body) = Assert.Single(server.Received);
        Assert.Equal("https://pdp.example.com/realm1/access/v1/evaluation", address?.AbsoluteUri);
        Assert.Equal("application/json", contentType);
        Assert.Equal(RequestId, requestId);
        Assert.True(JsonNode.DeepEquals(
            JsonNode.Parse(
                """
                {
                  "subject": {"type": "user", "id": "alice", "properties": {"department": "Sales"}},
                  "resource": {"type": "document", "id": "123", "properties": {"owner": "bob"}},
                  "action": {"name": "can_read", "properties": {"method": "GET"}},
                  "context": {"time": "1985-10-26T01:22-07:00"}
                }
                """),
            JsonNode.Parse(body)),
            body);
    }

    [Fact]
    public async Task Denial_IsAnswer_WithItsContext()
    {
        var server = new ScriptedDecisionPoint().Answers(
            """{"decision": false, "context": {"reason": "Subject is a viewer of the resource"}, "unknown": 1}""");

        var decision = Answer(await server.Client().EvaluateAsync(Evaluation("123"), cancellationToken: Cancellation));

        Assert.False(decision.Decision);
        Assert.Equal("Subject is a viewer of the resource", decision.Context?["reason"]?.GetValue<string>());
    }

    [Fact]
    public async Task NoIdentifierGiven_OneIsSentAndReturned()
    {
        var server = new ScriptedDecisionPoint().Answers(Permitted);

        var outcome = await server.Client().EvaluateAsync(Evaluation("123"), cancellationToken: Cancellation);

        var sent = Assert.Single(server.Received).RequestId;
        Assert.False(string.IsNullOrEmpty(sent));
        Assert.Equal(sent, Assert.IsType<AuthZenOutcome<AuthZenDecision>.Answered>(outcome.Value).RequestId);
    }

    [Fact]
    public async Task Refusal_IsNotDenial()
    {
        var server = new ScriptedDecisionPoint().Answers("not yours", HttpStatusCode.Forbidden, mediaType: "text/plain");

        var outcome = await server.Client().EvaluateAsync(Evaluation("123"), Call, Cancellation);

        Assert.Equal(new AuthZenRefused(HttpStatusCode.Forbidden, "not yours", RequestId), outcome.Value);
    }

    [Fact]
    public async Task SilentServer_TimesOut()
    {
        var time = new FakeTimeProvider();
        var server = new ScriptedDecisionPoint().Does(async cancellation =>
        {
            time.Advance(TimeSpan.FromSeconds(3));
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellation);
            return new HttpResponseMessage();
        });

        var outcome = await server.Client(time, options => options.Timeout = TimeSpan.FromSeconds(3))
            .EvaluateAsync(Evaluation("123"), Call, Cancellation);

        Assert.Equal(new AuthZenTimedOut(RequestId), outcome.Value);
    }

    [Fact]
    public async Task CallerCancellation_IsThrown_NotReportedAsTimeout()
    {
        using var caller = CancellationTokenSource.CreateLinkedTokenSource(Cancellation);
        var server = new ScriptedDecisionPoint().Does(async cancellation =>
        {
            await caller.CancelAsync();
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellation);
            return new HttpResponseMessage();
        });

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => server.Client().EvaluateAsync(Evaluation("123"), Call, caller.Token));
    }

    [Fact]
    public async Task BrokenTransport_IsUnreachable()
    {
        var failure = new HttpRequestException("connection refused");
        var server = new ScriptedDecisionPoint().Does(_ => Task.FromException<HttpResponseMessage>(failure));

        var outcome = await server.Client().EvaluateAsync(Evaluation("123"), Call, Cancellation);

        Assert.Equal(new AuthZenUnreachable(failure, RequestId), outcome.Value);
    }

    [Theory]
    [InlineData("<html>")]
    [InlineData("null")]
    [InlineData("{}")]
    [InlineData("""{"decision": null}""")]
    [InlineData("""{"decision": "true"}""")]
    [InlineData("""{"decision": true, "context": "text"}""")]
    [InlineData("""{"decision": false, "decision": true}""")]
    [InlineData("""{"decision": true, "context": {"a": "1", "a": "2"}}""")]
    [InlineData("""{"Decision": true}""")]
    public async Task BodyThatIsNoDecision_IsMalformed(string body)
    {
        var server = new ScriptedDecisionPoint().Answers(body);

        var outcome = await server.Client().EvaluateAsync(Evaluation("123"), Call, Cancellation);

        Assert.IsType<AuthZenMalformed>(outcome.Value);
    }

    [Theory]
    [InlineData("""{"id": "1", "ID": "2"}""")]
    [InlineData("""{"nested": {"id": "1", "ID": "2"}}""")]
    public async Task ContextNamesThatDifferInCase_AreDistinct(string context)
    {
        var server = new ScriptedDecisionPoint().Answers($$"""{"decision": true, "context": {{context}}}""");

        var decision = Answer(await server.Client().EvaluateAsync(Evaluation("123"), Call, Cancellation));

        Assert.True(JsonNode.DeepEquals(JsonNode.Parse(context), decision.Context));
    }

    // A gateway may put an identifier of its own on the response.
    [Fact]
    public async Task IdentifierSetOnTheWay_DoesNotSpoilTheAnswer()
    {
        var server = new ScriptedDecisionPoint().Answers(Permitted, requestId: "gateway");

        var outcome = await server.Client().EvaluateAsync(Evaluation("123"), Call, Cancellation);

        Assert.True(Answer(outcome).Decision);
        Assert.Equal(RequestId, Assert.IsType<AuthZenOutcome<AuthZenDecision>.Answered>(outcome.Value).RequestId);
    }

    [Fact]
    public async Task RefusalInUnknownCharset_KeepsItsStatus()
    {
        var server = new ScriptedDecisionPoint().Does(_ =>
        {
            var response = new HttpResponseMessage(HttpStatusCode.BadGateway) { Content = new ByteArrayContent([1, 2]) };
            response.Content.Headers.TryAddWithoutValidation("Content-Type", "text/plain; charset=nonexistent");
            return Task.FromResult(response);
        });

        var outcome = await server.Client().EvaluateAsync(Evaluation("123"), Call, Cancellation);

        Assert.Equal(new AuthZenRefused(HttpStatusCode.BadGateway, null, RequestId), outcome.Value);
    }

    [Theory]
    [InlineData("one\r\ntwo")]
    [InlineData("requ\u00eate")]
    public async Task IdentifierThatIsNoHeaderValue_IsRefusedBeforeSending(string requestId)
    {
        var server = new ScriptedDecisionPoint();

        await Assert.ThrowsAsync<ArgumentException>(
            () => server.Client().EvaluateAsync(Evaluation("123"), new() { RequestId = requestId }, Cancellation));
        Assert.Empty(server.Received);
    }

    [Fact]
    public async Task Batch_SendsDefaultsOverridesAndSemantic_ReadsDecisionsInOrder()
    {
        var server = new ScriptedDecisionPoint().Answers($$"""{"evaluations": [{{Permitted}}, {{Denied}}, {{Permitted}}]}""");

        var answer = Answer(await server.Client().EvaluateManyAsync(
            Batch(AuthZenSemantics.ExecuteAll) with { Context = Parse("""{"time": "now"}""") }, Call, Cancellation));

        Assert.Equal([true, false, true], answer.Evaluations.Select(one => one.Decision));
        var received = Assert.Single(server.Received);
        Assert.Equal("https://pdp.example.com/realm1/access/v1/evaluations", received.Address?.AbsoluteUri);
        Assert.True(JsonNode.DeepEquals(
            JsonNode.Parse(
                """
                {
                  "subject": {"type": "user", "id": "alice"},
                  "action": {"name": "can_read"},
                  "context": {"time": "now"},
                  "evaluations": [
                    {"resource": {"type": "document", "id": "1"}},
                    {"resource": {"type": "document", "id": "2"}},
                    {"resource": {"type": "document", "id": "3"}, "action": {"name": "can_edit"}}
                  ],
                  "options": {"evaluations_semantic": "execute_all"}
                }
                """),
            JsonNode.Parse(received.Body)),
            received.Body);
    }

    [Theory]
    [InlineData(AuthZenSemantics.DenyOnFirstDeny, new[] { true, false })]
    [InlineData(AuthZenSemantics.DenyOnFirstDeny, new[] { false })]
    [InlineData(AuthZenSemantics.PermitOnFirstPermit, new[] { false, true })]
    [InlineData(AuthZenSemantics.PermitOnFirstPermit, new[] { true })]
    public async Task BatchStoppedByItsSemantic_IsAnswered(string semantic, bool[] decisions)
    {
        var outcome = await EvaluateAsync(semantic, decisions);

        Assert.Equal(decisions, Answer(outcome).Evaluations.Select(one => one.Decision));
    }

    [Theory]
    [InlineData(null, new[] { true, false })]
    [InlineData(AuthZenSemantics.ExecuteAll, new[] { true, false })]
    [InlineData(AuthZenSemantics.ExecuteAll, new[] { true, true, true, true })]
    [InlineData(AuthZenSemantics.DenyOnFirstDeny, new bool[0])]
    [InlineData(AuthZenSemantics.DenyOnFirstDeny, new[] { true, true })]
    [InlineData(AuthZenSemantics.DenyOnFirstDeny, new[] { false, false })]
    [InlineData(AuthZenSemantics.PermitOnFirstPermit, new[] { false, false })]
    [InlineData(AuthZenSemantics.PermitOnFirstPermit, new[] { true, true })]
    public async Task BatchOfAnotherLength_IsMalformed(string? semantic, bool[] decisions)
    {
        var outcome = await EvaluateAsync(semantic, decisions);

        Assert.IsType<AuthZenMalformed>(outcome.Value);
    }

    [Theory]
    [InlineData("{}")]
    [InlineData("""{"evaluations": null}""")]
    [InlineData("""{"evaluations": [{"decision": true}, null, {"decision": true}]}""")]
    [InlineData(Permitted)]
    public async Task BatchWithoutDecisions_IsMalformed(string body)
    {
        var server = new ScriptedDecisionPoint().Answers(body);

        var outcome = await server.Client().EvaluateManyAsync(Batch(null), Call, Cancellation);

        Assert.IsType<AuthZenMalformed>(outcome.Value);
    }

    [Fact]
    public async Task EmptyBatch_IsNotSent()
    {
        var server = new ScriptedDecisionPoint();

        await Assert.ThrowsAsync<ArgumentException>(
            () => server.Client().EvaluateManyAsync(Batch(null) with { Evaluations = [] }, Call, Cancellation));
        Assert.Empty(server.Received);
    }

    [Fact]
    public async Task OperationWithoutAddress_IsUnsupported_AndNotSent()
    {
        var server = new ScriptedDecisionPoint();
        var client = server.Client(configure: options => options.Endpoints = new AuthZenEndpoints
        {
            Evaluation = new Uri("https://pdp.example.com/check"),
        });

        Assert.IsType<AuthZenUnsupported>((await client.EvaluateManyAsync(Batch(null), Call, Cancellation)).Value);
        Assert.IsType<AuthZenUnsupported>((await client.SearchSubjectsAsync(SampleRequests.Subjects, Call, Cancellation)).Value);
        Assert.IsType<AuthZenUnsupported>((await client.SearchResourcesAsync(SampleRequests.Resources, Call, Cancellation)).Value);
        Assert.IsType<AuthZenUnsupported>((await client.SearchActionsAsync(SampleRequests.Actions, Call, Cancellation)).Value);
        Assert.Empty(server.Received);
    }

    [Fact]
    public void OptionsThatCannotWork_AreRefused()
    {
        Assert.IsType<OptionsValidationException>(Refusal(options => options.Timeout = TimeSpan.Zero));
        Assert.IsType<OptionsValidationException>(Refusal(options => options.Endpoints = new AuthZenEndpoints
        {
            Evaluation = new Uri("/check", UriKind.Relative),
        }));
        // What a configuration without this address binds to.
        Assert.IsType<OptionsValidationException>(Refusal(options => options.Endpoints = new AuthZenEndpoints
        {
            Evaluation = null!,
        }));
        Assert.IsType<OptionsValidationException>(Refusal(options => options.MetadataLifetime = TimeSpan.MaxValue));
        Assert.IsType<OptionsValidationException>(Refusal(options => options.MetadataLifetime = Timeout.InfiniteTimeSpan));
    }

    [Fact]
    public void Timeout_IsTheOnlyDeadline()
    {
        var services = new ServiceCollection();
        var http = services.AddAuthZenClient(options =>
            options.Endpoints = AuthZenEndpoints.AtDefaultPaths(ScriptedDecisionPoint.BaseAddress));
        using var provider = services.BuildServiceProvider();

        using var client = provider.GetRequiredService<IHttpClientFactory>().CreateClient(http.Name);

        Assert.Equal(Timeout.InfiniteTimeSpan, client.Timeout);
    }

    [Theory]
    [InlineData("http://pdp.example.com", false, false)]
    [InlineData("http://pdp.example.com", true, true)]
    [InlineData("https://pdp.example.com", false, true)]
    [InlineData("ftp://pdp.example.com", true, false)]
    public void AddressWithoutTls_IsRefused_UnlessAllowed(string address, bool allowHttp, bool accepted)
    {
        var refusal = Refusal(options =>
        {
            options.Endpoints = AuthZenEndpoints.AtDefaultPaths(new Uri(address));
            options.AllowHttp = allowHttp;
        });

        Assert.Equal(accepted ? null : typeof(OptionsValidationException), refusal?.GetType());
    }

    private static Exception? Refusal(Action<AuthZenClientOptions> configure)
    {
        var services = new ServiceCollection();
        services.AddAuthZenClient(options =>
        {
            options.Endpoints = AuthZenEndpoints.AtDefaultPaths(ScriptedDecisionPoint.BaseAddress);
            configure(options);
        });
        using var provider = services.BuildServiceProvider();

        return Record.Exception(() => provider.GetRequiredService<IOptions<AuthZenClientOptions>>().Value);
    }

    private static async Task<AuthZenOutcome<AccessEvaluationsResponse>> EvaluateAsync(string? semantic, bool[] decisions)
    {
        var server = new ScriptedDecisionPoint().Answers(
            $$"""{"evaluations": [{{string.Join(", ", decisions.Select(one => one ? Permitted : Denied))}}]}""");

        return await server.Client().EvaluateManyAsync(Batch(semantic), Call, Cancellation);
    }

    private static AccessEvaluationsRequest Batch(string? semantic) => new()
    {
        Subject = Entity("user", "alice"),
        Action = new AuthZenAction { Name = "can_read" },
        Evaluations =
        [
            new AccessEvaluationRequest { Resource = Entity("document", "1") },
            new AccessEvaluationRequest { Resource = Entity("document", "2") },
            new AccessEvaluationRequest
            {
                Resource = Entity("document", "3"),
                Action = new AuthZenAction { Name = "can_edit" },
            },
        ],
        Options = semantic is null ? null : new AuthZenEvaluationsOptions { EvaluationsSemantic = semantic },
    };

    private static AccessEvaluationRequest Evaluation(string document) => new()
    {
        Subject = Entity("user", "alice"),
        Action = new AuthZenAction { Name = "can_read" },
        Resource = Entity("document", document),
    };

    private static AuthZenEntity Entity(string type, string id) => new() { Type = type, Id = id };

    private static JsonElement Parse(string json) => JsonElement.Parse(json);

    private static TAnswer Answer<TAnswer>(AuthZenOutcome<TAnswer> outcome)
        => Assert.IsType<AuthZenOutcome<TAnswer>.Answered>(outcome.Value).Answer;
}
