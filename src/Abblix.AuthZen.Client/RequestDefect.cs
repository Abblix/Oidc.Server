// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Text;
using System.Text.Json;

namespace Abblix.AuthZen.Client;

/// <summary>
/// What keeps a request from being asked, naming the member; null when nothing does. It lacks what the
/// specification requires (sections 5, 7.1.1 and 8), carries properties or a context that are no object, or carries
/// JSON that would not arrive as written (section 11.5).
/// </summary>
internal static class RequestDefect
{
    public static string? Of(AccessEvaluationRequest request)
        => Carried(request, string.Empty)
            ?? Required(request.Subject, request.Resource, request.Action, string.Empty);

    /// <summary>Each item is judged as it will be evaluated, with the defaults applied (section 7.1.1).</summary>
    public static string? Of(AccessEvaluationsRequest request, IReadOnlyList<AccessEvaluationRequest> items)
    {
        var defaults = Sent(request.Subject, "subject")
            ?? Sent(request.Resource, "resource")
            ?? Sent(request.Action, "action")
            ?? Object(request.Context, "context")
            ?? Semantic(request.Options?.EvaluationsSemantic);

        return defaults ?? items.Select((item, index) => OfItem(request, item, $"evaluations[{index}]"))
            .FirstOrDefault(defect => defect is not null);
    }

    public static string? Of(SubjectSearchRequest request)
        => Sent(request.Subject, "subject")
            ?? Sent(request.Action, "action")
            ?? Sent(request.Resource, "resource")
            ?? Object(request.Context, "context")
            ?? Sent(request.Page)
            ?? Typed(request.Subject, "subject")
            ?? Named(request.Action, "action")
            ?? Identified(request.Resource, "resource");

    public static string? Of(ResourceSearchRequest request)
        => Sent(request.Subject, "subject")
            ?? Sent(request.Action, "action")
            ?? Sent(request.Resource, "resource")
            ?? Object(request.Context, "context")
            ?? Sent(request.Page)
            ?? Identified(request.Subject, "subject")
            ?? Named(request.Action, "action")
            ?? Typed(request.Resource, "resource");

    public static string? Of(ActionSearchRequest request)
        => Sent(request.Subject, "subject")
            ?? Sent(request.Resource, "resource")
            ?? Object(request.Context, "context")
            ?? Sent(request.Page)
            ?? Identified(request.Subject, "subject")
            ?? Identified(request.Resource, "resource");

    // The item's own members are what it adds to the request, so only they are inspected; what it lacks is judged
    // on the members it is evaluated with.
    private static string? OfItem(AccessEvaluationsRequest request, AccessEvaluationRequest? item, string at)
    {
        if (item is null)
            return Defect(at, "is null");

        return Carried(item, $"{at}.")
            ?? Required(
                item.Subject ?? request.Subject,
                item.Resource ?? request.Resource,
                item.Action ?? request.Action,
                $"{at}.");
    }

    private static string? Carried(AccessEvaluationRequest request, string at)
        => Sent(request.Subject, $"{at}subject")
            ?? Sent(request.Resource, $"{at}resource")
            ?? Sent(request.Action, $"{at}action")
            ?? Object(request.Context, $"{at}context");

    private static string? Required(AuthZenEntity? subject, AuthZenEntity? resource, AuthZenAction? action, string at)
        => Identified(subject, $"{at}subject")
            ?? Identified(resource, $"{at}resource")
            ?? Named(action, $"{at}action");

    // The searched entity: its type alone is required, and an identifier is ignored (sections 8.4.1 and 8.5.1).
    private static string? Typed(AuthZenEntity? entity, string member)
    {
        if (entity is null)
            return Defect(member, "is required");

        return string.IsNullOrWhiteSpace(entity.Type) ? Defect($"{member}.type", "is required") : null;
    }

    private static string? Identified(AuthZenEntity? entity, string member)
        => Typed(entity, member) ?? (string.IsNullOrWhiteSpace(entity!.Id) ? Defect($"{member}.id", "is required") : null);

    private static string? Named(AuthZenAction? action, string member)
    {
        if (action is null)
            return Defect(member, "is required");

        return string.IsNullOrWhiteSpace(action.Name) ? Defect($"{member}.name", "is required") : null;
    }

    private static string? Sent(AuthZenEntity? entity, string member)
        => Text(entity?.Type, $"{member}.type")
            ?? Text(entity?.Id, $"{member}.id")
            ?? Object(entity?.Properties, $"{member}.properties");

    private static string? Sent(AuthZenAction? action, string member)
        => Text(action?.Name, $"{member}.name") ?? Object(action?.Properties, $"{member}.properties");

    private static string? Sent(AuthZenPage? page)
    {
        if (page?.Limit < 0)
            return Defect("page.limit", "must not be negative");

        return Text(page?.Token, "page.token") ?? Object(page?.Properties, "page.properties");
    }

    // Section 7.1.2.1 names exactly these: a decision point ignoring another one would answer every item.
    private static string? Semantic(string? semantic)
        => semantic is null or AuthZenSemantics.ExecuteAll or AuthZenSemantics.DenyOnFirstDeny
            or AuthZenSemantics.PermitOnFirstPermit
            ? null
            : Defect(
                "options.evaluations_semantic",
                $"must be one of {AuthZenSemantics.ExecuteAll}, {AuthZenSemantics.DenyOnFirstDeny} or "
                + AuthZenSemantics.PermitOnFirstPermit);

    // The serializer replaces an unpaired surrogate with U+FFFD, so another value would be asked about.
    private static string? Text(string? value, string member)
    {
        var at = 0;
        while (at < value?.Length)
        {
            if (!Rune.TryGetRuneAt(value, at, out var rune))
                return Defect(member, "carries an unpaired surrogate");

            at += rune.Utf16SequenceLength;
        }

        return null;
    }

    private static string? Object(JsonElement? value, string member)
    {
        if (value is not { } element)
            return null;

        if (element.ValueKind != JsonValueKind.Object)
            return Defect(member, "must be a JSON object");

        try
        {
            return Ambiguity(element) is { } ambiguity ? Defect(member, ambiguity) : null;
        }
        // What reading a name or a string that is no valid Unicode throws.
        catch (InvalidOperationException)
        {
            return Defect(member, "carries text that is not valid Unicode");
        }
    }

    // A member name repeated in one object is written as it is, and each reader picks one of the values.
    private static string? Ambiguity(JsonElement element)
    {
        if (element.ValueKind == JsonValueKind.Object)
        {
            var names = new HashSet<string>(StringComparer.Ordinal);
            return element.EnumerateObject()
                .Select(property => names.Add(property.Name) ? Ambiguity(property.Value) : "repeats a member name")
                .FirstOrDefault(defect => defect is not null);
        }

        if (element.ValueKind == JsonValueKind.Array)
        {
            return element.EnumerateArray().Select(Ambiguity).FirstOrDefault(defect => defect is not null);
        }

        if (element.ValueKind == JsonValueKind.String)
            _ = element.GetString();

        return null;
    }

    private static string Defect(string member, string what) => $"'{member}' {what}.";
}
