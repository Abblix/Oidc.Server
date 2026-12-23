// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Text.Json;
using Abblix.AuthZen.Server;

namespace Abblix.AuthZen.Conformance.TestHost;

/// <summary>
/// The fixture of the OpenID AuthZEN certification scenario, sections 4.1 to 4.5: two users, two records, and a
/// policy over read, write and delete. A property a request carries overrides the one the fixture holds.
/// </summary>
public sealed class CertificationFixture : IPolicyDecisionPoint, ISubjectSearch, IResourceSearch, IActionSearch
{
    private const string User = "user";
    private const string Record = "record";
    private const string Admin = "admin";
    private const string Archived = "archived";
    private const string Alice = "alice";

    private const string Read = "read";
    private const string Write = "write";
    private const string Delete = "delete";

    private static readonly Dictionary<string, string?> Roles = new() { [Alice] = null, ["bob"] = Admin };

    private static readonly Dictionary<string, string> Statuses = new()
    {
        ["record-1"] = "active",
        ["record-2"] = Archived,
    };

    private static readonly string[] Actions = [Read, Write, Delete];

    public ValueTask<PdpRefusal?> ScreenAsync(AuthZenQuestion question, CancellationToken cancellationToken)
        => default;

    public Task<AuthZenDecision> EvaluateAsync(
        AuthZenQuestion question, ActionName action, CancellationToken cancellationToken)
        => Task.FromResult(new AuthZenDecision { Decision = IsPermitted(question.Subject, action, question.Resource) });

    ValueTask<PdpRefusal?> IActionSearch.ScreenAsync(
        ActionSearchQuestion question, CancellationToken cancellationToken)
        => default;

    Task<ActionSearchAnswer> IActionSearch.SearchAsync(
        ActionSearchQuestion question, CancellationToken cancellationToken)
        => Task.FromResult(new ActionSearchAnswer(
            Actions
                .Where(name => IsPermitted(question.Subject, new ActionName(name, null), question.Resource))
                .Select(name => new AuthZenAction { Name = name })
                .ToArray(),
            Context: null));

    ValueTask<PdpRefusal?> IResourceSearch.ScreenAsync(
        ResourceSearchQuestion question, CancellationToken cancellationToken)
        => default;

    Task<ResourceSearchAnswer> IResourceSearch.SearchAsync(
        ResourceSearchQuestion question, CancellationToken cancellationToken)
        => Task.FromResult(new ResourceSearchAnswer(
            Statuses.Keys
                .Where(id => IsPermitted(
                    question.Subject,
                    question.Action,
                    new Resource(question.ResourceType, id, question.ResourceProperties)))
                .Select(id => new AuthZenEntity { Type = question.ResourceType, Id = id })
                .ToArray(),
            Context: null));

    ValueTask<PdpRefusal?> ISubjectSearch.ScreenAsync(
        SubjectSearchQuestion question, CancellationToken cancellationToken)
        => default;

    Task<SubjectSearchAnswer> ISubjectSearch.SearchAsync(
        SubjectSearchQuestion question, CancellationToken cancellationToken)
        => Task.FromResult(new SubjectSearchAnswer(
            Roles.Keys
                .Where(id => IsPermitted(
                    new Subject(question.SubjectType, id, question.SubjectProperties),
                    question.Action,
                    question.Resource))
                .Select(id => new AuthZenEntity { Type = question.SubjectType, Id = id })
                .ToArray(),
            Context: null));

    private static bool IsPermitted(Subject subject, ActionName action, Resource resource)
    {
        if (!IsInFixture(subject, resource))
            return false;

        return action.Name switch
        {
            Read => true,
            Write => MayWrite(subject, resource),
            Delete => subject.Id == Alice && Member(action.Properties, "soft")?.ValueKind == JsonValueKind.True,
            _ => false,
        };
    }

    private static bool IsInFixture(Subject subject, Resource resource)
        => subject.Type == User && Roles.ContainsKey(subject.Id)
            && resource.Type == Record && Statuses.ContainsKey(resource.Id);

    /// <summary>An archived record takes an administrator; any other, alice.</summary>
    private static bool MayWrite(Subject subject, Resource resource)
        => (Text(resource.Properties, "status") ?? Statuses[resource.Id]) == Archived
            ? (Text(subject.Properties, "role") ?? Roles[subject.Id]) == Admin
            : subject.Id == Alice;

    private static string? Text(JsonElement? properties, string name)
        => Member(properties, name) is { ValueKind: JsonValueKind.String } value ? value.GetString() : null;

    private static JsonElement? Member(JsonElement? properties, string name)
        => properties is { ValueKind: JsonValueKind.Object } bag && bag.TryGetProperty(name, out var value)
            ? value
            : null;
}
