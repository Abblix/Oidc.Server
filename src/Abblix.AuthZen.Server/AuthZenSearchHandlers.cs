// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;

namespace Abblix.AuthZen.Server;

/// <summary>The route handlers of the searches (section 8), over the searches the host registered.</summary>
internal static class AuthZenSearchHandlers
{
    /// <summary>Section 8.6: the actions the subject may perform on the resource, paged if asked.</summary>
    internal static async Task<IResult> SearchActionsAsync(
        RequestBody<ActionSearchRequest> body,
        HttpContext context,
        IActionSearch search,
        IOptions<AuthZenServerOptions> options,
        CancellationToken cancellationToken)
    {
        if (!body.TryGet(out var request, out var refusal))
            return refusal;

        if (!AuthZenBinding.AreObjects(
                out refusal, subject: request.Subject, resource: request.Resource, context: request.Context)
            || !AuthZenBinding.TryBind(context.User, request.Subject, request.Resource, request.Context, out var question, out refusal)
            || !PageRequest.TryBind(
                request.Page, options.Value.MaxPageSize, next => request with { Page = next }, out var page, out refusal))
        {
            return refusal;
        }

        var searched = new ActionSearchQuestion(question.Caller, question.Subject, question.Resource, question.Context);
        if (await search.ScreenAsync(searched, cancellationToken) is { } refused)
            return AuthZenBinding.Refuse(refused);

        var answer = await search.SearchAsync(searched, cancellationToken);

        var (window, carried) = PageRequest.Cut(answer.Actions, page);
        return AuthZenBinding.Answer(new ActionSearchResponse { Page = carried, Context = answer.Context, Results = window });
    }

    /// <summary>Section 8.4: the subjects that may perform the action on the resource, paged if asked.</summary>
    internal static async Task<IResult> SearchSubjectsAsync(
        RequestBody<SubjectSearchRequest> body,
        HttpContext context,
        ISubjectSearch search,
        IOptions<AuthZenServerOptions> options,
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
            || !PageRequest.TryBind(
                request.Page, options.Value.MaxPageSize, next => request with { Page = next }, out var page, out refusal))
        {
            return refusal;
        }

        if (await search.ScreenAsync(question, cancellationToken) is { } refused)
            return AuthZenBinding.Refuse(refused);

        var answer = await search.SearchAsync(question, cancellationToken);

        var (window, carried) = PageRequest.Cut(answer.Subjects, page);
        return AuthZenBinding.Answer(new SubjectSearchResponse { Page = carried, Context = answer.Context, Results = window });
    }

    /// <summary>Section 8.5: the resources on which the subject may perform the action, paged if asked.</summary>
    internal static async Task<IResult> SearchResourcesAsync(
        RequestBody<ResourceSearchRequest> body,
        HttpContext context,
        IResourceSearch search,
        IOptions<AuthZenServerOptions> options,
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
            || !PageRequest.TryBind(
                request.Page, options.Value.MaxPageSize, next => request with { Page = next }, out var page, out refusal))
        {
            return refusal;
        }

        if (await search.ScreenAsync(question, cancellationToken) is { } refused)
            return AuthZenBinding.Refuse(refused);

        var answer = await search.SearchAsync(question, cancellationToken);

        var (window, carried) = PageRequest.Cut(answer.Resources, page);
        return AuthZenBinding.Answer(new ResourceSearchResponse { Page = carried, Context = answer.Context, Results = window });
    }
}
