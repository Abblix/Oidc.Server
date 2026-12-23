// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Text.Json.Nodes;
using Abblix.AuthZen;
using Abblix.AuthZen.Client;
using Xunit;

namespace Abblix.AuthZen.UnitTests;

public sealed class AuthZenClientSearchTests
{
    private static readonly AuthZenEntity Alice = new() { Type = "user", Id = "alice@example.com" };
    private static readonly AuthZenEntity Account = new() { Type = "account", Id = "123" };
    private static readonly AuthZenAction Read = new() { Name = "can_read" };

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task SubjectSearch_ReadsTheSpecificationsExample()
    {
        var server = new ScriptedDecisionPoint().Answers(
            """{"results": [{"type": "user", "id": "alice@example.com"}, {"type": "user", "id": "bob@example.com"}]}""");

        var answer = Answer(await server.Client().SearchSubjectsAsync(
            new SubjectSearchRequest { Subject = new AuthZenEntity { Type = "user" }, Action = Read, Resource = Account },
            cancellationToken: Cancellation));

        Assert.Equal(["alice@example.com", "bob@example.com"], answer.Results.Select(found => found.Id));
        AssertSent(
            server,
            "https://pdp.example.com/realm1/access/v1/search/subject",
            """{"subject": {"type": "user"}, "action": {"name": "can_read"}, "resource": {"type": "account", "id": "123"}}""");
    }

    [Fact]
    public async Task ActionSearch_ReadsTheSpecificationsExample()
    {
        var server = new ScriptedDecisionPoint().Answers("""{"results": [{"name": "can_read"}, {"name": "can_write"}]}""");

        var answer = Answer(await server.Client().SearchActionsAsync(
            new ActionSearchRequest { Subject = Alice, Resource = Account }, cancellationToken: Cancellation));

        Assert.Equal(["can_read", "can_write"], answer.Results.Select(found => found.Name));
        AssertSent(
            server,
            "https://pdp.example.com/realm1/access/v1/search/action",
            """{"subject": {"type": "user", "id": "alice@example.com"}, "resource": {"type": "account", "id": "123"}}""");
    }

    [Fact]
    public async Task ResourceSearch_WalksTwoPages()
    {
        var server = new ScriptedDecisionPoint()
            .Answers("""{"page": {"next_token": "a3M9NDU2"}, "results": [{"type": "account", "id": "123"}]}""")
            .Answers("""{"page": {"next_token": "", "count": 1, "total": 2}, "results": [{"type": "account", "id": "456"}]}""");
        var client = server.Client();

        var first = Answer(await client.SearchResourcesAsync(Resources(token: null), cancellationToken: Cancellation));
        var second = Answer(await client.SearchResourcesAsync(
            Resources(first.Page?.NextToken), cancellationToken: Cancellation));

        Assert.Equal("123", Assert.Single(first.Results).Id);
        Assert.Equal(new AuthZenPageResult("a3M9NDU2"), first.Page);
        Assert.Equal("456", Assert.Single(second.Results).Id);
        Assert.Equal(new AuthZenPageResult(string.Empty, 1, 2), second.Page);
        Assert.Equal(["""{"limit":1}""", """{"token":"a3M9NDU2","limit":1}"""], server.Received.Select(PageOf));
    }

    [Fact]
    public async Task NothingFound_IsEmptyAnswer()
    {
        var server = new ScriptedDecisionPoint()
            .Answers("""{"results": []}""").Answers("""{"results": []}""").Answers("""{"results": []}""");
        var client = server.Client();

        Assert.Empty(Answer(await client.SearchSubjectsAsync(SampleRequests.Subjects, cancellationToken: Cancellation)).Results);
        Assert.Empty(Answer(await client.SearchResourcesAsync(SampleRequests.Resources, cancellationToken: Cancellation)).Results);
        Assert.Empty(Answer(await client.SearchActionsAsync(SampleRequests.Actions, cancellationToken: Cancellation)).Results);
    }

    [Theory]
    [InlineData("{}")]
    [InlineData("""{"results": null}""")]
    [InlineData("""{"results": [null]}""")]
    [InlineData("""{"results": [{"type": "account"}]}""")]
    [InlineData("""{"results": [{"id": "123"}]}""")]
    [InlineData("""{"results": [{"type": "account", "id": "123"}, {"type": "user", "id": "alice@example.com"}]}""")]
    [InlineData("""{"page": {"count": 1, "total": 102}, "results": [{"type": "account", "id": "123"}]}""")]
    public async Task ResultsThatCannotBeTrusted_AreMalformed(string body)
    {
        var server = new ScriptedDecisionPoint().Answers(body);

        var outcome = await server.Client().SearchResourcesAsync(Resources(token: null), cancellationToken: Cancellation);

        Assert.IsType<AuthZenMalformed>(outcome.Value);
    }

    [Fact]
    public async Task SubjectOfAnotherType_IsMalformed()
    {
        var server = new ScriptedDecisionPoint().Answers("""{"results": [{"type": "group", "id": "sales"}]}""");

        var outcome = await server.Client().SearchSubjectsAsync(
            SampleRequests.Subjects, cancellationToken: Cancellation);

        Assert.IsType<AuthZenMalformed>(outcome.Value);
    }

    [Fact]
    public async Task NamelessAction_IsMalformed()
    {
        var server = new ScriptedDecisionPoint().Answers("""{"results": [{"name": "can_read"}, {}]}""");

        var outcome = await server.Client().SearchActionsAsync(SampleRequests.Actions, cancellationToken: Cancellation);

        Assert.IsType<AuthZenMalformed>(outcome.Value);
    }

    private static ResourceSearchRequest Resources(string? token) => new()
    {
        Subject = Alice,
        Action = Read,
        Resource = new AuthZenEntity { Type = "account" },
        Page = new AuthZenPage { Limit = 1, Token = token },
    };

    private static string? PageOf((Uri? Address, string? ContentType, string? RequestId, string Body) received)
        => JsonNode.Parse(received.Body)?["page"]?.ToJsonString();

    private static void AssertSent(ScriptedDecisionPoint server, string address, string body)
    {
        var received = Assert.Single(server.Received);
        Assert.Equal(address, received.Address?.AbsoluteUri);
        Assert.True(JsonNode.DeepEquals(JsonNode.Parse(body), JsonNode.Parse(received.Body)), received.Body);
    }

    private static TAnswer Answer<TAnswer>(AuthZenOutcome<TAnswer> outcome)
        => Assert.IsType<AuthZenOutcome<TAnswer>.Answered>(outcome.Value).Answer;
}
