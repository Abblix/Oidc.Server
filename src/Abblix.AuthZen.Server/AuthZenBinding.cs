// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Diagnostics.CodeAnalysis;
using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Http;

namespace Abblix.AuthZen.Server;

/// <summary>
/// Turns what arrived on the wire into what a decision point is asked, refusing what the specification
/// says cannot be asked.
/// </summary>
/// <remarks>
/// Every refusal here is a 400 with an error message string, the transport binding's shape for a
/// request that omits a required attribute (sections 10.1.1 and 10.1.2). What a present value MEANS -
/// whether this subject type is known, whether this resource exists - is not decided here: that is the
/// decision point's, through <see cref="IPolicyDecisionPoint.ScreenAsync"/>.
/// </remarks>
internal static class AuthZenBinding
{
    private const string ForeignToken =
        "'page.token' must come from the previous page of this same request, and nothing else in it may change.";

    /// <summary>The page to cut, and the fingerprint the token of the page after it carries.</summary>
    internal readonly record struct PageRequest(int Offset, int Limit, string Fingerprint);

    internal static bool TryBind(
        ClaimsPrincipal caller,
        AuthZenEntity? subject,
        AuthZenEntity? resource,
        JsonElement? context,
        [NotNullWhen(true)] out AuthZenQuestion? question,
        [NotNullWhen(false)] out IResult? refusal)
    {
        question = null;

        if (!TryBindEntity(subject, "subject", out var boundSubject, out refusal)
            || !TryBindEntity(resource, "resource", out var boundResource, out refusal))
        {
            return false;
        }

        question = new AuthZenQuestion(
            caller,
            new Subject(boundSubject.Type, boundSubject.Id, boundSubject.Properties),
            new Resource(boundResource.Type, boundResource.Id, boundResource.Properties),
            context);
        return true;
    }

    internal static bool TryBindResourceSearch(
        ClaimsPrincipal caller,
        ResourceSearchRequest request,
        [NotNullWhen(true)] out ResourceSearchQuestion? question,
        [NotNullWhen(false)] out IResult? refusal)
    {
        question = null;

        if (!TryBindEntity(request.Subject, "subject", out var subject, out refusal)
            || !TryBindAction(request.Action, out var action, out refusal))
        {
            return false;
        }

        if (!TryBindSearched(request.Resource, "resource", out var searched, out refusal))
            return false;

        question = new ResourceSearchQuestion(
            caller,
            new Subject(subject.Type, subject.Id, subject.Properties),
            action,
            searched.Type,
            searched.Properties,
            request.Context);
        return true;
    }

    /// <summary>Binds a subject search; the subject's identifier is dropped, since section 8.4.1 has it ignored.</summary>
    internal static bool TryBindSubjectSearch(
        ClaimsPrincipal caller,
        SubjectSearchRequest request,
        [NotNullWhen(true)] out SubjectSearchQuestion? question,
        [NotNullWhen(false)] out IResult? refusal)
    {
        question = null;

        if (!TryBindSearched(request.Subject, "subject", out var searched, out refusal)
            || !TryBindAction(request.Action, out var action, out refusal)
            || !TryBindEntity(request.Resource, "resource", out var resource, out refusal))
        {
            return false;
        }

        question = new SubjectSearchQuestion(
            caller,
            searched.Type,
            searched.Properties,
            action,
            new Resource(resource.Type, resource.Id, resource.Properties),
            request.Context);
        return true;
    }

    internal static bool TryBindAction(
        AuthZenAction? action,
        [NotNullWhen(true)] out ActionName? bound,
        [NotNullWhen(false)] out IResult? refusal)
    {
        bound = null;

        // Recording a denial for a blank name would turn a typo into an access decision.
        refusal = action switch
        {
            null => BadRequest("'action' is required."),
            { Name: var name } when string.IsNullOrWhiteSpace(name) => BadRequest("'action.name' is required."),
            _ => null,
        };

        if (refusal is not null)
            return false;

        bound = new ActionName(action!.Name!, action.Properties);
        return true;
    }

    /// <summary>Refuses a context or properties that is present and not a JSON object (sections 5.1 to 5.4).</summary>
    /// <remarks>The prefix is the path of the message holding the members, empty for the request itself.</remarks>
    internal static bool AreObjects(
        [NotNullWhen(false)] out IResult? refusal,
        string prefix = "",
        AuthZenEntity? subject = null,
        AuthZenEntity? resource = null,
        AuthZenAction? action = null,
        JsonElement? context = null)
    {
        (string Name, JsonElement? Value)[] members =
        [
            ("subject.properties", subject?.Properties),
            ("resource.properties", resource?.Properties),
            ("action.properties", action?.Properties),
            ("context", context),
        ];

        foreach (var (name, value) in members)
        {
            if (value is { ValueKind: not JsonValueKind.Object })
            {
                refusal = BadRequest($"'{prefix}{name}' must be an object.");
                return false;
            }
        }

        refusal = null;
        return true;
    }

    /// <summary>The same check over a batch: the defaults, then each item, which has to be an object itself.</summary>
    internal static bool AreObjects(
        AccessEvaluationsRequest request,
        [NotNullWhen(false)] out IResult? refusal)
    {
        if (!AreObjects(
                out refusal,
                subject: request.Subject,
                resource: request.Resource,
                action: request.Action,
                context: request.Context))
        {
            return false;
        }

        var items = request.Evaluations ?? [];
        for (var index = 0; index < items.Count; index++)
        {
            var path = $"evaluations[{index}]";
            if (items[index] is not { } item)
            {
                refusal = BadRequest($"'{path}' must be an object.");
                return false;
            }

            if (!AreObjects(out refusal, path + ".", item.Subject, item.Resource, item.Action, item.Context))
                return false;
        }

        return true;
    }

    /// <summary>Binds every item of a batch, filled in from the defaults, or refuses by the first bad one.</summary>
    internal static bool TryBindAll(
        ClaimsPrincipal caller,
        AccessEvaluationsRequest request,
        IReadOnlyList<AccessEvaluationRequest> items,
        [NotNullWhen(true)] out IReadOnlyList<(AuthZenQuestion Question, ActionName Action)>? questions,
        [NotNullWhen(false)] out IResult? refusal)
    {
        questions = null;

        if (!AreObjects(request, out refusal))
            return false;

        var bound = new List<(AuthZenQuestion Question, ActionName Action)>(items.Count);
        foreach (var item in items)
        {
            if (!TryBind(
                    caller,
                    item.Subject ?? request.Subject,
                    item.Resource ?? request.Resource,
                    item.Context ?? request.Context,
                    out var question,
                    out refusal)
                || !TryBindAction(item.Action ?? request.Action, out var action, out refusal))
            {
                return false;
            }

            bound.Add((question, action));
        }

        questions = bound;
        return true;
    }

    /// <summary>Reads the page asked for, or none when the caller named neither a limit nor a token.</summary>
    /// <param name="page">The page as the caller asked for it.</param>
    /// <param name="requestWith">The request itself with another page in place of the asked one.</param>
    /// <param name="requested">The page to cut, null for the whole answer.</param>
    /// <param name="refusal">Why the page cannot be given.</param>
    internal static bool TryBindPage<TRequest>(
        AuthZenPage? page,
        Func<AuthZenPage, TRequest> requestWith,
        out PageRequest? requested,
        [NotNullWhen(false)] out IResult? refusal)
    {
        requested = null;
        refusal = null;

        if (page is { Properties: { ValueKind: not JsonValueKind.Object } })
        {
            refusal = BadRequest("'page.properties' must be an object.");
            return false;
        }

        // Without a limit and a token the caller asks for no pages.
        if (page is not ({ Limit: not null } or { Token.Length: > 0 }))
            return true;

        if (page.Limit < 0)
        {
            refusal = BadRequest("'page.limit' must not be negative.");
            return false;
        }

        var fingerprint = PageToken.Fingerprint(requestWith(page with { Token = null, Limit = null }));

        // No answer holds more than int.MaxValue results, so a larger limit asks for no less than that one.
        int? asked = page.Limit is { } most ? (int)Math.Min(most, int.MaxValue) : null;

        if (page.Token is not { Length: > 0 } token)
        {
            requested = new PageRequest(Offset: 0, asked.GetValueOrDefault(), fingerprint);
            return true;
        }

        // The token keeps the limit, since the specification's own example (figure 17) sends the token alone.
        if (!PageToken.TryRead(token, fingerprint, out var offset, out var limit) || (asked ?? limit) != limit)
        {
            refusal = BadRequest(ForeignToken);
            return false;
        }

        requested = new PageRequest(offset, limit, fingerprint);
        return true;
    }

    /// <summary>An answer of the API: a 200 with a JSON object (section 10.1).</summary>
    internal static IResult Answer<TAnswer>(TAnswer answer) => Results.Json(answer, AuthZenJson.Options);

    /// <summary>The transport binding's refusal: a status and an error message string (section 10.1.2).</summary>
    internal static IResult BadRequest(string message)
        => Results.Text(message, statusCode: StatusCodes.Status400BadRequest);

    /// <summary>A decision point's refusal, in the same shape.</summary>
    internal static IResult Refuse(PdpRefusal refusal)
        => Results.Text(refusal.Message, statusCode: refusal.StatusCode);

    private static bool TryBindSearched(
        AuthZenEntity? entity,
        string key,
        out (string Type, JsonElement? Properties) bound,
        [NotNullWhen(false)] out IResult? refusal)
    {
        bound = default;

        refusal = entity switch
        {
            null => BadRequest($"'{key}' is required."),
            { Type: null or "" } => BadRequest($"'{key}.type' is required."),
            _ => null,
        };

        if (refusal is not null)
            return false;

        bound = (entity!.Type!, entity.Properties);
        return true;
    }

    private static bool TryBindEntity(
        AuthZenEntity? entity,
        string key,
        out (string Type, string Id, JsonElement? Properties) bound,
        [NotNullWhen(false)] out IResult? refusal)
    {
        bound = default;

        refusal = entity switch
        {
            null => BadRequest($"'{key}' is required."),
            { Type: null or "" } => BadRequest($"'{key}.type' is required."),
            { Id: null or "" } => BadRequest($"'{key}.id' is required."),
            _ => null,
        };

        if (refusal is not null)
            return false;

        bound = (entity!.Type!, entity.Id!, entity.Properties);
        return true;
    }
}
