// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json.Nodes;
using Xunit;

namespace Abblix.AuthZen.UnitTests.Conformance;

// Knows a decision point only by HTTP: literal messages of the AuthZEN Authorization API 1.0, none built with our types.
// The decision point is expected to decide by ReferencePolicy.
internal sealed class DecisionPointChecks(HttpClient http, string identifier)
{
    private const string Evaluation = "/access/v1/evaluation";
    private const string Evaluations = "/access/v1/evaluations";
    private const string SubjectSearch = "/access/v1/search/subject";
    private const string ResourceSearch = "/access/v1/search/resource";
    private const string ActionSearch = "/access/v1/search/action";

    private const string Alice = """ "subject": {"type": "user", "id": "alice@example.com"} """;
    private const string Read = """ "action": {"name": "can_read"} """;
    private const string First = """ "resource": {"type": "document", "id": "1"} """;
    private const string Documents = """ "resource": {"type": "document"} """;
    private const string Permitted = $"{{{Alice}, {Read}, {First}}}";

    private const string Three = """
        "evaluations": [
          {"resource": {"type": "document", "id": "2"}},
          {"resource": {"type": "document", "id": "3"}},
          {"resource": {"type": "document", "id": "1"}}
        ]
        """;

    // The key opens with the section of the specification a check stands for.
    public static IReadOnlyDictionary<string, Func<DecisionPointChecks, Task>> All { get; } =
        new Dictionary<string, Func<DecisionPointChecks, Task>>
        {
            ["5.5 permit and denial are both 200"] = checks => checks.PermitAndDenialAsync(),
            ["5.1-5.4 properties and context reach the policy"] = checks => checks.EverythingArrivesAsync(),
            ["7.1.1 defaults fill an evaluation and yield to its own"] = checks => checks.DefaultsAsync(),
            ["7.1 no evaluations is a single evaluation"] = checks => checks.NoEvaluationsAsync(),
            ["7.1.2.1 semantics"] = checks => checks.SemanticsAsync(),
            ["7.2 decisions come in request order"] = checks => checks.OrderAsync(),
            ["8.1 a found entity is permitted by evaluation"] = checks => checks.FoundIsPermittedAsync(),
            ["8.2 pages walk the whole result"] = checks => checks.PagesAsync(),
            ["8.2 a changed request is refused mid-pagination"] = checks => checks.ChangedMidwayAsync(),
            ["8.2.3 the next page is asked for by its token alone"] = checks => checks.TokenAloneAsync(),
            ["8.2 a request with reordered members is the same request"] = checks => checks.ReorderedMidwayAsync(),
            ["8.2.1 a limit of zero is allowed"] = checks => checks.LimitOfZeroAsync(),
            ["8.3 results are entities of the searched type"] = checks => checks.TypesAsync(),
            ["8.3 the page comes first"] = checks => checks.PageFirstAsync(),
            ["8.4.1, 8.5.1 the identifier of the searched entity is ignored"] = checks => checks.SearchedIdentifierAsync(),
            ["9.1.1, 9.2.3 metadata names this decision point over https"] = checks => checks.MetadataAsync(),
            ["9.2.2 metadata omits parameters without values"] = checks => checks.MetadataWithoutNullsAsync(),
            ["9.2.3 another path has no metadata of ours"] = checks => checks.ForeignMetadataPathAsync(),
            ["10.1 a body that is not the JSON object is refused"] = checks => checks.BrokenBodiesAsync(),
            ["10.1.1 a missing required attribute is a 400"] = checks => checks.MissingAttributesAsync(),
            ["10.1.1 unknown fields are ignored"] = checks => checks.UnknownFieldsAsync(),
            ["10.1.3 the request identifier is echoed"] = checks => checks.EchoAsync(),
            ["11.5 a repeated member name is refused"] = checks => checks.RepeatedNamesAsync(),
            ["11.5 a paged search refuses an unpaired surrogate"] = checks => checks.UnpairedSurrogatesAsync(),
            ["11.5 answers carry no null"] = checks => checks.NoNullsAsync(),
            ["5.1-5.4 context and properties are objects"] = checks => checks.ObjectAttributesAsync(),
            ["7.1 an evaluation is an object"] = checks => checks.NullEvaluationAsync(),
            ["11.5 invalid text is refused"] = checks => checks.InvalidTextAsync(),
            ["10.1.1 an integral number is an integer"] = checks => checks.IntegersAsync(),
            ["8.2.1 a token belongs to the search that issued it"] = checks => checks.ForeignSearchTokenAsync(),
        };

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    private async Task PermitAndDenialAsync()
    {
        Assert.True(Decision(await AnswerAsync(Evaluation, Permitted)));
        Assert.False(Decision(await AnswerAsync(
            Evaluation, $$$"""{{{{Alice}}}, {{{Read}}}, "resource": {"type": "document", "id": "3"}}""")));
    }

    private async Task EverythingArrivesAsync()
    {
        var answer = await AnswerAsync(Evaluation, """
            {
              "subject": {"type": "user", "id": "alice@example.com", "properties": {"department": "Sales"}},
              "action": {"name": "can_read", "properties": {"method": "GET"}},
              "resource": {"type": "document", "id": "1", "properties": {"schema": {"tags": [1, true, null]}}},
              "context": {"time": "1985-10-26T01:22-07:00"}
            }
            """);

        Assert.True(JsonNode.DeepEquals(
            JsonNode.Parse("""
                [{"department": "Sales"}, {"method": "GET"}, {"schema": {"tags": [1, true, null]}}, {"time": "1985-10-26T01:22-07:00"}]
                """),
            answer["context"]!["received"]));
    }

    private async Task DefaultsAsync()
    {
        // The figure of section 7.1.1: the last evaluation overrides the default action.
        var answer = await AnswerAsync(Evaluations, $$$"""
            {
              {{{Alice}}}, "context": {"time": "2024-05-31T15:22-07:00"}, {{{Read}}},
              "evaluations": [
                {"resource": {"type": "document", "id": "2"}},
                {"action": {"name": "can_edit"}, "resource": {"type": "document", "id": "2"}},
                {"action": {"name": "can_edit"}, "resource": {"type": "document", "id": "1"}, "context": {"own": 1}}
              ]
            }
            """);

        Assert.Equal([true, false, true], Decisions(answer));
        Assert.Equal(
            ["""{"time":"2024-05-31T15:22-07:00"}""", """{"time":"2024-05-31T15:22-07:00"}""", """{"own":1}"""],
            answer["evaluations"]!.AsArray().Select(one => one!["context"]!["received"]![3]!.ToJsonString()));
    }

    private async Task NoEvaluationsAsync()
    {
        Assert.True(Decision(await AnswerAsync(Evaluations, Permitted)));
        Assert.True(Decision(await AnswerAsync(Evaluations, $$$"""{{{{Alice}}}, {{{Read}}}, {{{First}}}, "evaluations": []}""")));
    }

    private async Task SemanticsAsync()
    {
        foreach (var (options, expected) in new (string, bool[])[]
        {
            ("""{"another_option": "value"}""", [true, false, true]),
            ("""{"evaluations_semantic": "execute_all"}""", [true, false, true]),
            ("""{"evaluations_semantic": "deny_on_first_deny"}""", [true, false]),
            ("""{"evaluations_semantic": "permit_on_first_permit"}""", [true]),
        })
        {
            Assert.Equal(expected, Decisions(await AnswerAsync(
                Evaluations, $$$"""{{{{Alice}}}, {{{Read}}}, {{{Three}}}, "options": {{{options}}}}""")));
        }

        await RefusedAsync(
            Evaluations, $$$"""{{{{Alice}}}, {{{Read}}}, {{{Three}}}, "options": {"evaluations_semantic": "other"}}""");
    }

    private async Task OrderAsync()
    {
        var answer = await AnswerAsync(Evaluations, $"{{{Alice}, {Read}, {Three}}}");

        Assert.Equal(["2", "3", "1"], answer["evaluations"]!.AsArray().Select(one => one!["context"]!["resource"]!.GetValue<string>()));
        Assert.Equal([true, false, true], Decisions(answer));
        Assert.False(answer.ContainsKey("decision"));
    }

    private async Task FoundIsPermittedAsync()
    {
        var found = Results(await AnswerAsync(ResourceSearch, $"{{{Alice}, {Read}, {Documents}}}"));

        Assert.Equal(2, found.Count);
        foreach (var resource in found)
        {
            Assert.True(Decision(await AnswerAsync(
                Evaluation, $$$"""{{{{Alice}}}, {{{Read}}}, "resource": {{{resource!.ToJsonString()}}}}""")));
        }
    }

    private async Task PagesAsync()
    {
        foreach (var (path, question) in Searches())
        {
            var whole = Results(await AnswerAsync(path, $"{{{question}}}"));
            Assert.Equal(2, whole.Count);

            var first = await AnswerAsync(path, $$$"""{{{{question}}}, "page": {"limit": 1}}""");
            var token = NextToken(first);
            Assert.NotEmpty(token);

            var last = await AnswerAsync(path, $$$"""{{{{question}}}, "page": {"limit": 1, "token": "{{{token}}}"}}""");
            Assert.Empty(NextToken(last));
            Assert.Equal(1, last["page"]!["count"]!.GetValue<int>());
            Assert.Equal(2, last["page"]!["total"]!.GetValue<int>());

            Assert.Equal(
                whole.Select(one => one!.ToJsonString()),
                [Assert.Single(Results(first))!.ToJsonString(), Assert.Single(Results(last))!.ToJsonString()]);
        }
    }

    private async Task ChangedMidwayAsync()
    {
        const string question = $"{Alice}, {Read}, {Documents}";
        var token = NextToken(await AnswerAsync(ResourceSearch, $$$"""{{{{question}}}, "page": {"limit": 1}}"""));

        foreach (var changed in new[]
        {
            $$$"""{{{{question}}}, "page": {"limit": 2, "token": "{{{token}}}"}}""",
            $$$"""{{{{question}}}, "context": {"new": true}, "page": {"limit": 1, "token": "{{{token}}}"}}""",
            $$$"""{{{{Alice}}}, "action": {"name": "can_edit"}, {{{Documents}}}, "page": {"limit": 1, "token": "{{{token}}}"}}""",
            $$$"""{{{{question}}}, "page": {"limit": 1, "token": "nobody issued it"}}""",
            $$$"""{{{{question}}}, "page": {"limit": 1, "token": "{{{token}}}", "properties": {"sort": "name"} }}""",
        })
        {
            await RefusedAsync(ResourceSearch, changed);
        }
    }

    // Figures 15 and 17 of section 8.2.3: the second request names the token and no limit.
    private async Task TokenAloneAsync()
    {
        const string question = $"{Alice}, {Read}, {Documents}";
        var token = NextToken(await AnswerAsync(ResourceSearch, $$$"""{{{{question}}}, "page": {"limit": 1}}"""));

        var last = await AnswerAsync(ResourceSearch, $$$"""{{{{question}}}, "page": {"token": "{{{token}}}"}}""");

        Assert.Equal("2", Assert.Single(Results(last))!["id"]!.GetValue<string>());
        Assert.Empty(NextToken(last));

        // The limit still holds when only the token carries it.
        var none = NextToken(await AnswerAsync(ResourceSearch, $$$"""{{{{question}}}, "page": {"limit": 0}}"""));
        var stillNone = await AnswerAsync(ResourceSearch, $$$"""{{{{question}}}, "page": {"token": "{{{none}}}"}}""");

        Assert.Empty(Results(stillNone));
        Assert.NotEmpty(NextToken(stillNone));
    }

    private async Task UnpairedSurrogatesAsync()
    {
        const string page = """ "page": {"limit": 1} """;
        await RefusedAsync(
            ResourceSearch, $$$"""{{{{Alice}}}, {{{Read}}}, {{{Documents}}}, "context": {"a": "\ud800"}, {{{page}}}}""");
        await RefusedAsync(
            ResourceSearch,
            $$$"""{"subject": {"type": "user", "id": "a", "properties": {"a": "\ud800"}}, {{{Read}}}, {{{Documents}}}, {{{page}}}}""");
    }

    private async Task ReorderedMidwayAsync()
    {
        const string context = """ "context": {"a": 1, "b": {"c": [1, 2], "d": 2}} """;
        const string reordered = """ "context": {"b": {"d": 2, "c": [1, 2]}, "a": 1} """;
        var token = NextToken(await AnswerAsync(
            ResourceSearch, $$$"""{{{{Alice}}}, {{{Read}}}, {{{Documents}}}, {{{context}}}, "page": {"limit": 1}}"""));

        Assert.Single(Results(await AnswerAsync(
            ResourceSearch,
            $$$"""{"page": {"token": "{{{token}}}", "limit": 1}, {{{reordered}}}, {{{Documents}}}, {{{Read}}}, {{{Alice}}}}""")));
    }

    private async Task LimitOfZeroAsync()
    {
        var answer = await AnswerAsync(ResourceSearch, $$$"""{{{{Alice}}}, {{{Read}}}, {{{Documents}}}, "page": {"limit": 0}}""");

        Assert.Empty(Results(answer));
        Assert.NotEmpty(NextToken(answer));
        Assert.Equal(2, answer["page"]!["total"]!.GetValue<int>());
    }

    private async Task TypesAsync()
    {
        foreach (var (path, question) in Searches())
        {
            Assert.All(Results(await AnswerAsync(path, $"{{{question}}}")), one =>
            {
                if (path == ActionSearch)
                    Assert.NotEmpty(one!["name"]!.GetValue<string>());
                else
                    Assert.Equal(path == SubjectSearch ? "user" : "document", one!["type"]!.GetValue<string>());
            });
        }

        Assert.Empty(Results(await AnswerAsync(
            ActionSearch, $$$"""{{{{Alice}}}, "resource": {"type": "document", "id": "none"}}""")));
    }

    private async Task PageFirstAsync()
    {
        foreach (var (path, question) in Searches())
            Assert.Equal("page", (await AnswerAsync(path, $$$"""{{{{question}}}, "page": {"limit": 1}}""")).GetAt(0).Key);
    }

    private async Task SearchedIdentifierAsync()
    {
        Assert.Equal(2, Results(await AnswerAsync(ResourceSearch, $"{{{Alice}, {Read}, {First}}}")).Count);
        Assert.Equal(2, Results(await AnswerAsync(SubjectSearch, Permitted)).Count);
    }

    private async Task MetadataAsync()
    {
        using var response = await http.GetAsync(MetadataAddress(), Cancellation);
        var metadata = await ObjectAsync(response);

        Assert.Equal(identifier, metadata["policy_decision_point"]!.GetValue<string>());
        Assert.True(response.Headers.CacheControl?.MaxAge > TimeSpan.Zero);
        foreach (var (parameter, path) in new[]
        {
            ("access_evaluation_endpoint", Evaluation),
            ("access_evaluations_endpoint", Evaluations),
            ("search_subject_endpoint", SubjectSearch),
            ("search_resource_endpoint", ResourceSearch),
            ("search_action_endpoint", ActionSearch),
        })
        {
            Assert.Equal(identifier + path, metadata[parameter]!.GetValue<string>());
        }
    }

    private async Task MetadataWithoutNullsAsync()
    {
        using var response = await http.GetAsync(MetadataAddress(), Cancellation);
        var metadata = await ObjectAsync(response);

        Assert.All(metadata, parameter => Assert.NotNull(parameter.Value));
        Assert.False(metadata.ContainsKey("capabilities"));
    }

    private async Task ForeignMetadataPathAsync()
    {
        using var response = await http.GetAsync(MetadataAddress() + "/another", Cancellation);

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    private async Task BrokenBodiesAsync()
    {
        foreach (var path in new[] { Evaluation, Evaluations, SubjectSearch, ResourceSearch, ActionSearch })
        {
            foreach (var body in new[] { "", "null", "[]", "\"text\"", "{", """{"subject": "alice"}""" })
                await RefusedAsync(path, body);
        }

        // RFC 8259 section 8.1 lets a receiver skip a byte order mark.
        using var marked = new ByteArrayContent([0xEF, 0xBB, 0xBF, .. Encoding.UTF8.GetBytes(Permitted)]);
        marked.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        using var accepted = await http.PostAsync(
            new Uri(identifier).AbsolutePath.TrimEnd('/') + Evaluation, marked, Cancellation);
        Assert.True(Decision(await ObjectAsync(accepted)));

        using var response = await PostAsync(Evaluation, Permitted, contentType: "text/plain");
        Assert.InRange((int)response.StatusCode, 400, 499);
    }

    private async Task MissingAttributesAsync()
    {
        foreach (var body in new[]
        {
            "{}",
            $"{{{Read}, {First}}}",
            $"{{{Alice}, {First}}}",
            $"{{{Alice}, {Read}}}",
            $$$"""{"subject": {"id": "alice@example.com"}, {{{Read}}}, {{{First}}}}""",
            $$$"""{"subject": {"type": "user"}, {{{Read}}}, {{{First}}}}""",
            $$$"""{"subject": null, {{{Read}}}, {{{First}}}}""",
            $$$"""{{{{Alice}}}, "action": {}, {{{First}}}}""",
            $$$"""{{{{Alice}}}, {{{Read}}}, "resource": {"id": "1"}}""",
            $$$"""{{{{Alice}}}, {{{Read}}}, "resource": {"type": "document"}}""",
            // One rule for the three: blank is missing.
            $$$"""{"subject": {"type": " ", "id": "alice@example.com"}, {{{Read}}}, {{{First}}}}""",
            $$$"""{"subject": {"type": "user", "id": " "}, {{{Read}}}, {{{First}}}}""",
            $$$"""{{{{Alice}}}, "action": {"name": " "}, {{{First}}}}""",
            $$$"""{"Subject": {"type": "user", "id": "alice@example.com"}, {{{Read}}}, {{{First}}}}""",
        })
        {
            await RefusedAsync(Evaluation, body);
        }

        await RefusedAsync(Evaluations, $$$"""{{{{Alice}}}, "evaluations": [{{{Permitted}}}, {{{{First}}}}]}""");
        await RefusedAsync(SubjectSearch, $$$"""{"subject": {}, {{{Read}}}, {{{First}}}}""");
        await RefusedAsync(SubjectSearch, $$$"""{"subject": {"type": "user"}, {{{First}}}}""");
        await RefusedAsync(ResourceSearch, $$$"""{{{{Alice}}}, {{{Read}}}, "resource": {}}""");
        await RefusedAsync(ResourceSearch, $$$"""{{{{Alice}}}, {{{Read}}}, "resource": {"type": " "}}""");
        await RefusedAsync(ActionSearch, $"{{{Alice}}}");
    }

    private async Task UnknownFieldsAsync()
        => Assert.True(Decision(await AnswerAsync(Evaluation, """
            {
              "future": [1], "resource": {"id": "1", "future": {}, "type": "document"},
              "action": {"future": null, "name": "can_read"},
              "subject": {"id": "alice@example.com", "type": "user", "future": 1}
            }
            """)));

    private async Task EchoAsync()
    {
        const string failing = """ "resource": {"type": "document", "id": "failing"} """;
        foreach (var body in new[] { Permitted, "{}", $"{{{Alice}, {Read}, {failing}}}" })
        {
            using var response = await PostAsync(Evaluation, body, requestId: "bfe9eb29-ab87-4ca3-be83-a1d5d8305716");

            Assert.Equal(["bfe9eb29-ab87-4ca3-be83-a1d5d8305716"], response.Headers.GetValues("X-Request-ID"));
        }
    }

    private async Task RepeatedNamesAsync()
    {
        await RefusedAsync(Evaluation, $$$"""{{{{Alice}}}, {{{Alice}}}, {{{Read}}}, {{{First}}}}""");
        await RefusedAsync(Evaluation, $$$"""{{{{Alice}}}, {{{Read}}}, {{{First}}}, "context": {"a": 1, "\u0061": 2}}""");
    }

    private async Task NoNullsAsync()
    {
        // The policy adds no context to a decision on a resource it does not know.
        const string unknown = """ "resource": {"type": "document", "id": "unknown"} """;
        var questions = Searches().Append((Evaluation, $"{Alice}, {Read}, {unknown}"));
        foreach (var (path, question) in questions)
            Assert.DoesNotContain("null", (await AnswerAsync(path, $"{{{question}}}")).ToJsonString(), StringComparison.Ordinal);
    }

    private async Task ObjectAttributesAsync()
    {
        foreach (var wrong in new[] { "\"text\"", "5", "true", "[1]" })
        {
            var properties = $$"""{"type": "user", "id": "a", "properties": {{wrong}}}""";
            var document = $$"""{"type": "document", "id": "1", "properties": {{wrong}}}""";

            foreach (var (path, body, member) in new[]
            {
                (Evaluation, $$$"""{{{{Alice}}}, {{{Read}}}, {{{First}}}, "context": {{{wrong}}}}""", "'context'"),
                (Evaluation, $$$"""{"subject": {{{properties}}}, {{{Read}}}, {{{First}}}}""", "'subject.properties'"),
                (Evaluation, $$$"""{{{{Alice}}}, {{{Read}}}, "resource": {{{document}}}}""", "'resource.properties'"),
                (Evaluation,
                    $$$"""{{{{Alice}}}, "action": {"name": "can_read", "properties": {{{wrong}}}}, {{{First}}}}""",
                    "'action.properties'"),
                (Evaluations, $$$"""{{{{Alice}}}, {{{Read}}}, {{{Three}}}, "context": {{{wrong}}}}""", "'context'"),
                (Evaluations, $$$"""{"subject": {{{properties}}}, {{{Read}}}, {{{Three}}}}""", "'subject.properties'"),
                (Evaluations,
                    $$$"""{{{{Alice}}}, {{{Read}}}, "evaluations": [{{{{First}}}}, {{{{First}}}, "context": {{{wrong}}}}]}""",
                    "'evaluations[1].context'"),
                (Evaluations,
                    $$$"""{{{{Read}}}, "evaluations": [{"subject": {{{properties}}}, {{{First}}}}]}""",
                    "'evaluations[0].subject.properties'"),
                (Evaluations, $$$"""{{{{Alice}}}, {{{Read}}}, {{{First}}}, "context": {{{wrong}}}}""", "'context'"),
                (SubjectSearch,
                    $$$"""{"subject": {"type": "user", "properties": {{{wrong}}}}, {{{Read}}}, {{{First}}}}""",
                    "'subject.properties'"),
                (SubjectSearch, $$$"""{"subject": {"type": "user"}, {{{Read}}}, {{{First}}}, "context": {{{wrong}}}}""", "'context'"),
                (ResourceSearch,
                    $$$"""{{{{Alice}}}, {{{Read}}}, "resource": {"type": "document", "properties": {{{wrong}}}}}""",
                    "'resource.properties'"),
                (ResourceSearch, $$$"""{{{{Alice}}}, {{{Read}}}, {{{Documents}}}, "context": {{{wrong}}}}""", "'context'"),
                (ActionSearch, $$$"""{{{{Alice}}}, "resource": {{{document}}}}""", "'resource.properties'"),
                (ActionSearch, $$$"""{{{{Alice}}}, {{{First}}}, "context": {{{wrong}}}}""", "'context'"),
                (ResourceSearch,
                    $$$"""{{{{Alice}}}, {{{Read}}}, {{{Documents}}}, "page": {"limit": 1, "properties": {{{wrong}}}}}""",
                    "'page.properties'"),
                (ActionSearch, $$$"""{{{{Alice}}}, {{{First}}}, "page": {"properties": {{{wrong}}}}}""", "'page.properties'"),
            })
            {
                await RefusedAsync(path, body, member);
            }
        }

        // A null is an attribute left out.
        Assert.True(Decision(await AnswerAsync(
            Evaluation,
            $$$"""{"subject": {"type": "user", "id": "alice@example.com", "properties": null}, {{{Read}}}, {{{First}}}, "context": null}""")));
    }

    private async Task NullEvaluationAsync()
    {
        await RefusedAsync(Evaluations, """{"evaluations": [null]}""", "'evaluations[0]'");
        await RefusedAsync(Evaluations, $$$"""{{{{Alice}}}, {{{Read}}}, {{{First}}}, "evaluations": [{}, null]}""", "'evaluations[1]'");
    }

    private async Task InvalidTextAsync()
    {
        var invalid = new[]
        {
            $$$"""{{{{Alice}}}, {{{Read}}}, {{{First}}}, "context": {"a": "~"}}""",
            $$$"""{{{{Alice}}}, {{{Read}}}, {{{First}}}, "context": {"~": 1}}""",
            $$$"""{{{{Alice}}}, {{{Read}}}, {{{First}}}, "ignored": "~"}""",
        };

        foreach (var body in invalid)
        {
            var bytes = Encoding.UTF8.GetBytes(body);
            bytes[Array.IndexOf(bytes, (byte)'~')] = 0xFF;
            await RefusedAsync(Evaluation, bytes);
        }

        foreach (var body in new[]
        {
            $$$"""{{{{Alice}}}, {{{Read}}}, {{{First}}}, "context": {"a": "\ud800"}}""",
            $$$"""{{{{Alice}}}, {{{Read}}}, {{{First}}}, "context": {"a": ["x\udc00y"]}}""",
            $$$"""{{{{Alice}}}, {{{Read}}}, {{{First}}}, "context": {"\ud800": 1}}""",
            $$$"""{{{{Alice}}}, {{{Read}}}, {{{First}}}, "ignored": {"a": "\ud800"}}""",
            $$$"""{"subject": {"type": "user", "id": "alice@example.com", "properties": {"a": "\ud800"}}, {{{Read}}}, {{{First}}}}""",
            $$$"""{{{{Alice}}}, {{{Read}}}, {{{First}}}, "x": 1, "x": 2}""",
            $$$"""{{{{Alice}}}, {{{Read}}}, {{{First}}}, "x": {"y": 1, "y": 2}}""",
        })
        {
            await RefusedAsync(Evaluation, body);
            await RefusedAsync(ResourceSearch, body);
        }

        // A paired surrogate is valid text.
        Assert.True(Decision(await AnswerAsync(
            Evaluation, $$$"""{{{{Alice}}}, {{{Read}}}, {{{First}}}, "context": {"a": "\ud83d\ude00"}}""")));
    }

    private async Task IntegersAsync()
    {
        const string question = $"{Alice}, {Read}, {Documents}";

        foreach (var one in new[] { "1", "1.0", "1e0", "10e-1" })
        {
            var answer = await AnswerAsync(ResourceSearch, $$$"""{{{{question}}}, "page": {"limit": {{{one}}}}}""");
            Assert.Single(Results(answer));
        }

        var huge = await AnswerAsync(ResourceSearch, $$$"""{{{{question}}}, "page": {"limit": 3000000000}}""");
        Assert.Equal(2, Results(huge).Count);
        Assert.Equal(2, Results(await AnswerAsync(
            ResourceSearch, $$$"""{{{{question}}}, "page": {"limit": 99999999999999999999999999999999999999}}""")).Count);

        foreach (var wrong in new[] { "\"1\"", "1.5", "-1", "-1.0", "true", "-99999999999999999999999999999999999999" })
            await RefusedAsync(ResourceSearch, $$$"""{{{{question}}}, "page": {"limit": {{{wrong}}}}}""");
    }

    private async Task ForeignSearchTokenAsync()
    {
        // Valid for all three searches, which ignore the parts they do not use.
        const string question = $"{Alice}, {Read}, {First}";

        foreach (var (issuer, others) in new[]
        {
            (ResourceSearch, new[] { SubjectSearch, ActionSearch }),
            (SubjectSearch, new[] { ResourceSearch, ActionSearch }),
            (ActionSearch, new[] { ResourceSearch, SubjectSearch }),
        })
        {
            var token = NextToken(await AnswerAsync(issuer, $$$"""{{{{question}}}, "page": {"limit": 1}}"""));
            Assert.NotEmpty(token);

            foreach (var other in others)
                await RefusedAsync(other, $$$"""{{{{question}}}, "page": {"token": "{{{token}}}"}}""");
        }
    }

    private static (string Path, string Question)[] Searches() =>
    [
        (SubjectSearch, $$$""" "subject": {"type": "user"}, {{{Read}}}, {{{First}}} """),
        (ResourceSearch, $"{Alice}, {Read}, {Documents}"),
        (ActionSearch, $"{Alice}, {First}"),
    ];

    private string MetadataAddress()
        => "/.well-known/authzen-configuration" + new Uri(identifier).AbsolutePath.TrimEnd('/');

    private static bool Decision(JsonObject answer) => answer["decision"]!.GetValue<bool>();

    private static IEnumerable<bool> Decisions(JsonObject answer)
        => answer["evaluations"]!.AsArray().Select(one => one!["decision"]!.GetValue<bool>());

    private static JsonArray Results(JsonObject answer) => answer["results"]!.AsArray();

    private static string NextToken(JsonObject answer) => answer["page"]!["next_token"]!.GetValue<string>();

    private async Task<JsonObject> AnswerAsync(string path, string body)
    {
        using var response = await PostAsync(path, body);
        return await ObjectAsync(response);
    }

    private static async Task<JsonObject> ObjectAsync(HttpResponseMessage response)
    {
        var body = await response.Content.ReadAsStringAsync(Cancellation);

        Assert.True(response.StatusCode == HttpStatusCode.OK, $"{(int)response.StatusCode}: {body}");
        Assert.Equal("application/json", response.Content.Headers.ContentType?.MediaType);
        return Assert.IsType<JsonObject>(JsonNode.Parse(body));
    }

    // Section 10.1.2: a 400 carries an error message string.
    private async Task RefusedAsync(string path, string body, string? member = null)
    {
        using var response = await PostAsync(path, body);

        Assert.True(response.StatusCode == HttpStatusCode.BadRequest, $"{path} answered {(int)response.StatusCode} to {body}");
        var message = await response.Content.ReadAsStringAsync(Cancellation);
        Assert.NotEmpty(message);
        if (member is not null)
            Assert.Contains(member, message, StringComparison.Ordinal);
    }

    private async Task RefusedAsync(string path, byte[] body)
    {
        using var content = new ByteArrayContent(body);
        content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        using var response = await http.PostAsync(new Uri(identifier).AbsolutePath.TrimEnd('/') + path, content, Cancellation);

        Assert.True(response.StatusCode == HttpStatusCode.BadRequest, $"{path} answered {(int)response.StatusCode}");
    }

    private async Task<HttpResponseMessage> PostAsync(
        string path, string body, string contentType = "application/json", string? requestId = null)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(identifier).AbsolutePath.TrimEnd('/') + path);
        request.Content = new StringContent(body, Encoding.UTF8);
        request.Content.Headers.ContentType = new MediaTypeHeaderValue(contentType);
        if (requestId is not null)
            request.Headers.Add("X-Request-ID", requestId);

        return await http.SendAsync(request, Cancellation);
    }
}
