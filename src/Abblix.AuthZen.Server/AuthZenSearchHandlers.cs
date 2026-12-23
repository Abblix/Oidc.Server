// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using Microsoft.AspNetCore.Http;

namespace Abblix.AuthZen.Server;

/// <summary>The route handlers of the searches (section 8), over whatever decision point is registered.</summary>
internal static class AuthZenSearchHandlers
{
    /// <summary>Section 8.6: the actions the subject may perform on the resource, paged if asked.</summary>
    internal static async Task<IResult> SearchActionsAsync(
        RequestBody<ActionSearchRequest> body,
        HttpContext context,
        IPolicyDecisionPoint decisionPoint,
        CancellationToken cancellationToken)
    {
        if (!body.TryGet(out var request, out var refusal))
            return refusal;

        if (!AuthZenBinding.AreObjects(
                out refusal, subject: request.Subject, resource: request.Resource, context: request.Context)
            || !AuthZenBinding.TryBind(context.User, request.Subject, request.Resource, request.Context, out var question, out refusal)
            || !AuthZenBinding.TryBindPage(
                request.Page, token => request with { Page = token }, out var page, out refusal))
        {
            return refusal;
        }

        if (await decisionPoint.ScreenAsync(question, cancellationToken) is { } refused)
            return AuthZenBinding.Refuse(refused);

        var answer = await decisionPoint.SearchActionsAsync(question, cancellationToken);

        var (window, carried) = Cut(answer.Actions, page);
        return AuthZenBinding.Answer(new ActionSearchResponse { Page = carried, Context = answer.Context, Results = window });
    }

    /// <summary>Section 8.4: the subjects that may perform the action on the resource, paged if asked.</summary>
    internal static async Task<IResult> SearchSubjectsAsync(
        RequestBody<SubjectSearchRequest> body,
        HttpContext context,
        ISubjectSearch search,
        CancellationToken cancellationToken)
    {
        if (!body.TryGet(out var request, out var refusal))
            return refusal;

        if (!AuthZenBinding.AreObjects(
                out refusal,
                subject: request.Subject,
                resource: request.Resource,
                action: request.Action,
                context: request.Context)
            || !AuthZenBinding.TryBindSubjectSearch(context.User, request, out var question, out refusal)
            || !AuthZenBinding.TryBindPage(
                request.Page, token => request with { Page = token }, out var page, out refusal))
        {
            return refusal;
        }

        if (await search.ScreenAsync(question, cancellationToken) is { } refused)
            return AuthZenBinding.Refuse(refused);

        var answer = await search.SearchAsync(question, cancellationToken);

        var (window, carried) = Cut(answer.Subjects, page);
        return AuthZenBinding.Answer(new SubjectSearchResponse { Page = carried, Context = answer.Context, Results = window });
    }

    /// <summary>Section 8.5: the resources on which the subject may perform the action, paged if asked.</summary>
    internal static async Task<IResult> SearchResourcesAsync(
        RequestBody<ResourceSearchRequest> body,
        HttpContext context,
        IPolicyDecisionPoint decisionPoint,
        CancellationToken cancellationToken)
    {
        if (!body.TryGet(out var request, out var refusal))
            return refusal;

        if (!AuthZenBinding.AreObjects(
                out refusal,
                subject: request.Subject,
                resource: request.Resource,
                action: request.Action,
                context: request.Context)
            || !AuthZenBinding.TryBindResourceSearch(context.User, request, out var question, out refusal)
            || !AuthZenBinding.TryBindPage(
                request.Page, token => request with { Page = token }, out var page, out refusal))
        {
            return refusal;
        }

        if (await decisionPoint.ScreenResourceSearchAsync(question, cancellationToken) is { } refused)
            return AuthZenBinding.Refuse(refused);

        var answer = await decisionPoint.SearchResourcesAsync(question, cancellationToken);

        var (window, carried) = Cut(answer.Resources, page);
        return AuthZenBinding.Answer(new ResourceSearchResponse { Page = carried, Context = answer.Context, Results = window });
    }

    /// <summary>Cuts the page asked for out of the whole answer, or hands the whole answer over when none was.</summary>
    private static (IReadOnlyList<T> Window, AuthZenPageResult? Page) Cut<T>(
        IReadOnlyList<T> whole, AuthZenBinding.PageRequest? page)
    {
        if (page is not { } requested)
            return (whole, null);

        // AuthZEN 8.2 permits the result set to change between pages.
        var window = whole.Skip(requested.Offset).Take(requested.Limit).ToArray();
        var after = requested.Offset + window.Length;

        return (window, new AuthZenPageResult(
            after < whole.Count ? PageToken.Issue(after, requested.Limit, requested.Fingerprint) : string.Empty,
            window.Length,
            whole.Count));
    }
}
