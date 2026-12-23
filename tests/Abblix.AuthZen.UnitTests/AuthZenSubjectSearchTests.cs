// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Net;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Text.Json;
using Abblix.AuthZen;
using Abblix.AuthZen.Server;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Xunit;

namespace Abblix.AuthZen.UnitTests;

// Over the library alone: the service registers no subject search.
public sealed class AuthZenSubjectSearchTests
{
    private const string Identifier = "https://pdp.example.com";

    private const string CallerHeader = "X-Test-Caller";
    private const string Auditor = "auditor";
    private const string Stranger = "stranger";

    private const string UserType = "user";
    private const string Alice = "alice";
    private const string Bob = "bob";
    private const string Carol = "carol";

    private const string Read = "can_read";

    private readonly Asked _asked = new();

    [Theory]
    [InlineData(null)]
    [InlineData(Carol)]
    public async Task Search_ReturnsPermittedSubjects_IgnoringSentId(string? sentId)
    {
        var found = await SearchAsync(Request() with { Subject = new AuthZenEntity { Type = UserType, Id = sentId } });

        Assert.Equal([Alice, Bob], found.Results.Select(subject => subject.Id));
        Assert.All(found.Results, subject => Assert.Equal(UserType, subject.Type));
        Assert.Null(found.Page);
    }

    [Fact]
    public async Task NobodyPermitted_ReturnsEmptyResults()
    {
        var answer = await PostAsync(Request() with { Action = new AuthZenAction { Name = "can_delete" } });

        Assert.Equal(HttpStatusCode.OK, answer.Status);
        using var document = JsonDocument.Parse(answer.Body);
        Assert.Equal(0, document.RootElement.GetProperty("results").GetArrayLength());
    }

    [Fact]
    public async Task EverythingSent_ReachesTheSearch()
    {
        await SearchAsync(Request() with
        {
            Subject = new AuthZenEntity { Type = UserType, Properties = JsonSerializer.SerializeToElement(new { department = "Sales" }) },
            Context = JsonSerializer.SerializeToElement(new { time = "evening" }),
        });

        var question = Assert.Single(_asked.Searched);
        Assert.Equal(UserType, question.SubjectType);
        Assert.Equal("Sales", question.SubjectProperties?.GetProperty("department").GetString());
        Assert.Equal(Read, question.Action.Name);
        Assert.Equal(("document", "1"), (question.Resource.Type, question.Resource.Id));
        Assert.Equal("evening", question.Context?.GetProperty("time").GetString());
    }

    public static TheoryData<string, SubjectSearchRequest> Malformed => new()
    {
        { "'subject' is required.", Request() with { Subject = null } },
        { "'subject.type' is required.", Request() with { Subject = new AuthZenEntity { Id = Alice } } },
        { "'action' is required.", Request() with { Action = null } },
        { "'resource' is required.", Request() with { Resource = null } },
        { "'resource.id' is required.", Request() with { Resource = new AuthZenEntity { Type = "document" } } },
        { "'page.limit' must not be negative.", Request() with { Page = new AuthZenPage { Limit = -1 } } },
    };

    [Theory]
    [MemberData(nameof(Malformed), DisableDiscoveryEnumeration = true)]
    public async Task MalformedRequest_IsRefused_BeforeAnythingIsAsked(string missing, SubjectSearchRequest request)
    {
        var answer = await PostAsync(request);

        Assert.Equal((HttpStatusCode.BadRequest, missing), (answer.Status, answer.Body));
        Assert.Equal(0, _asked.Screened);
        Assert.Empty(_asked.Searched);
    }

    [Fact]
    public async Task LimitOfOne_WalksBothSubjectsInTwoPages()
    {
        var first = await SearchAsync(Request() with { Page = new AuthZenPage { Limit = 1 } });
        Assert.Equal([Alice], first.Results.Select(subject => subject.Id));
        Assert.NotNull(first.Page);
        Assert.NotEmpty(first.Page.NextToken);

        var second = await SearchAsync(
            Request() with { Page = new AuthZenPage { Limit = 1, Token = first.Page.NextToken } });
        Assert.Equal([Bob], second.Results.Select(subject => subject.Id));
        Assert.Equal(new AuthZenPageResult(string.Empty, 1, 2), second.Page);
    }

    [Fact]
    public async Task CallerWithoutLeave_IsForbidden_BeforeSubjectsAreRead()
    {
        var answer = await PostAsync(Request(), Stranger);

        Assert.Equal(HttpStatusCode.Forbidden, answer.Status);
        Assert.Equal(1, _asked.Screened);
        Assert.Empty(_asked.Searched);
    }

    [Fact]
    public async Task EveryFoundSubject_IsPermittedByEvaluation()
    {
        var found = await SearchAsync(Request());

        Assert.NotEmpty(found.Results);
        foreach (var subject in found.Results)
        {
            Assert.True(await EvaluateAsync(subject));
        }

        Assert.False(await EvaluateAsync(new AuthZenEntity { Type = UserType, Id = Carol }));
    }

    [Theory]
    [InlineData(true, Identifier + AuthZenPaths.SearchSubject)]
    [InlineData(false, null)]
    public async Task Metadata_NamesTheSearch_OnlyWhereItIsOn(bool enabled, string? endpoint)
    {
        using var host = await StartAsync(enabled);

        using var document = JsonDocument.Parse(await host.GetTestClient().GetStringAsync(
            AuthZenPaths.Metadata, TestContext.Current.CancellationToken));

        Assert.Equal(enabled, document.RootElement.TryGetProperty("search_subject_endpoint", out var named));
        Assert.Equal(endpoint, enabled ? named.GetString() : null);
    }

    [Theory]
    [InlineData]
    [InlineData("urn:ietf:params:authzen:capability:one", "urn:ietf:params:authzen:capability:two")]
    public async Task Metadata_NamesCapabilities_OnlyWhereThereAreSome(params string[] capabilities)
    {
        using var host = await StartAsync(enabled: false, capabilities);

        using var document = JsonDocument.Parse(await host.GetTestClient().GetStringAsync(
            AuthZenPaths.Metadata, TestContext.Current.CancellationToken));

        Assert.Equal(Identifier, document.RootElement.GetProperty("policy_decision_point").GetString());
        Assert.True(document.RootElement.TryGetProperty("access_evaluation_endpoint", out _));
        Assert.Equal(capabilities.Length > 0, document.RootElement.TryGetProperty("capabilities", out var named));
        Assert.Equal(capabilities, capabilities.Length > 0 ? named.EnumerateArray().Select(one => one.GetString()) : []);
    }

    [Fact]
    public async Task SearchTurnedOff_HasNoRoute()
    {
        using var host = await StartAsync(enabled: false);

        using var response = await host.GetTestClient().PostAsJsonAsync(
            AuthZenPaths.SearchSubject, Request(), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    private static SubjectSearchRequest Request() => new()
    {
        Subject = new AuthZenEntity { Type = UserType },
        Action = new AuthZenAction { Name = Read },
        Resource = Document,
    };

    private static AuthZenEntity Document => new() { Type = "document", Id = "1" };

    private async Task<SubjectSearchResponse> SearchAsync(SubjectSearchRequest request)
    {
        var answer = await PostAsync(request);
        Assert.Equal(HttpStatusCode.OK, answer.Status);

        var response = JsonSerializer.Deserialize<SubjectSearchResponse>(answer.Body, JsonSerializerOptions.Web);
        Assert.NotNull(response);
        return response;
    }

    private async Task<bool> EvaluateAsync(AuthZenEntity subject)
    {
        var answer = await PostAsync(
            AuthZenPaths.Evaluation,
            new AccessEvaluationRequest
            {
                Subject = subject,
                Action = new AuthZenAction { Name = Read },
                Resource = Document,
            },
            Auditor);
        Assert.Equal(HttpStatusCode.OK, answer.Status);

        var decision = JsonSerializer.Deserialize<AuthZenDecision>(answer.Body, JsonSerializerOptions.Web);
        Assert.NotNull(decision);
        return decision.Decision;
    }

    private Task<Answer> PostAsync(SubjectSearchRequest request, string caller = Auditor)
        => PostAsync(AuthZenPaths.SearchSubject, request, caller);

    private async Task<Answer> PostAsync<TRequest>(string route, TRequest request, string caller)
    {
        using var host = await StartAsync(enabled: true);
        using var client = host.GetTestClient();
        client.DefaultRequestHeaders.Add(CallerHeader, caller);

        using var response = await client.PostAsJsonAsync(route, request, TestContext.Current.CancellationToken);

        return new Answer(
            response.StatusCode, await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
    }

    private Task<IHost> StartAsync(bool enabled, params string[] capabilities)
        => new HostBuilder()
            .ConfigureWebHost(web => web
                .UseTestServer()
                .ConfigureServices(services =>
                {
                    services.AddRouting();
                    services.AddSingleton(_asked);
                    services.AddAuthZen<Directory>().Configure(options =>
                    {
                        options.PolicyDecisionPoint = Identifier;
                        foreach (var capability in capabilities)
                            options.Capabilities.Add(capability);
                    });
                    if (enabled)
                        services.AddAuthZenSubjectSearch<Directory>();
                })
                .Configure(app =>
                {
                    app.UseRouting();
                    app.Use((context, next) =>
                    {
                        context.User = new ClaimsPrincipal(new ClaimsIdentity(
                            [new Claim(ClaimTypes.Name, context.Request.Headers[CallerHeader].ToString())], "test"));
                        return next(context);
                    });
                    app.UseEndpoints(endpoints =>
                    {
                        endpoints.MapAuthZenEndpoints();
                        endpoints.MapAuthZenMetadata();
                    });
                }))
            .StartAsync(TestContext.Current.CancellationToken);

    private sealed record Answer(HttpStatusCode Status, string Body);

    private sealed class Asked
    {
        public int Screened { get; set; }

        public List<SubjectSearchQuestion> Searched { get; } = [];
    }

    private sealed class Directory(Asked asked) : IPolicyDecisionPoint, ISubjectSearch
    {
        private static readonly (string Subject, string Action)[] Grants = [(Alice, Read), (Bob, Read), (Carol, "can_write")];

        public ValueTask<PdpRefusal?> ScreenAsync(SubjectSearchQuestion question, CancellationToken cancellationToken)
        {
            asked.Screened++;

            return ValueTask.FromResult(
                question.Caller.Identity?.Name == Auditor
                    ? null
                    : new PdpRefusal(StatusCodes.Status403Forbidden, Stranger));
        }

        public Task<SubjectSearchAnswer> SearchAsync(SubjectSearchQuestion question, CancellationToken cancellationToken)
        {
            asked.Searched.Add(question);

            return Task.FromResult(new SubjectSearchAnswer(
                [.. Grants.Where(grant => grant.Action == question.Action.Name)
                    .Select(grant => new AuthZenEntity { Type = question.SubjectType, Id = grant.Subject })],
                Context: null));
        }

        public ValueTask<PdpRefusal?> ScreenAsync(AuthZenQuestion question, CancellationToken cancellationToken)
            => ValueTask.FromResult<PdpRefusal?>(null);

        public Task<AuthZenDecision> EvaluateAsync(
            AuthZenQuestion question, ActionName action, CancellationToken cancellationToken)
            => Task.FromResult(new AuthZenDecision { Decision = Grants.Contains((question.Subject.Id, action.Name)) });

        public Task<ActionSearchAnswer> SearchActionsAsync(AuthZenQuestion question, CancellationToken cancellationToken)
            => throw new InvalidOperationException($"{nameof(Directory)} is not asked for actions.");

        public ValueTask<PdpRefusal?> ScreenResourceSearchAsync(
            ResourceSearchQuestion question, CancellationToken cancellationToken)
            => throw new InvalidOperationException($"{nameof(Directory)} is not asked for resources.");

        public Task<ResourceSearchAnswer> SearchResourcesAsync(
            ResourceSearchQuestion question, CancellationToken cancellationToken)
            => throw new InvalidOperationException($"{nameof(Directory)} is not asked for resources.");
    }
}
