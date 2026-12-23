// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Diagnostics.CodeAnalysis;
using System.Text.Json;
using Microsoft.AspNetCore.Http;

namespace Abblix.AuthZen.Server;

/// <summary>
/// The page to cut from a whole search answer: the one the caller asked for by a limit or a token, or the first one
/// under the server's ceiling.
/// </summary>
/// <param name="Offset">Where the page starts.</param>
/// <param name="Limit">The most results it carries.</param>
/// <param name="Asked">Whether the caller asked for pages.</param>
/// <param name="Fingerprint">The search and request the token of the next page continues.</param>
internal sealed record PageRequest(int Offset, int Limit, bool Asked, string Fingerprint)
{
    private const string ForeignToken =
        "'page.token' must come from the previous page of this same request, and nothing else in it may change.";

    /// <summary>Reads the page to cut, null for the whole answer.</summary>
    /// <param name="page">The page as the caller asked for it.</param>
    /// <param name="ceiling">The most results one answer carries, or null for no ceiling.</param>
    /// <param name="requestWith">The request itself with another page in place of the asked one.</param>
    /// <param name="requested">The page to cut.</param>
    /// <param name="refusal">Why the page cannot be given.</param>
    public static bool TryBind<TRequest>(
        AuthZenPage? page,
        int? ceiling,
        Func<AuthZenPage?, TRequest> requestWith,
        out PageRequest? requested,
        [NotNullWhen(false)] out IResult? refusal)
    {
        requested = null;
        refusal = Refuse(page);
        if (refusal is not null)
            return false;

        // Without a limit and a token the caller asks for no pages, and without a ceiling the answer is whole.
        var asked = page is { Limit: not null } or { Token.Length: > 0 };
        if (!asked && ceiling is null)
            return true;

        requested = Read(page, ceiling ?? int.MaxValue, asked, requestWith);
        refusal = requested is null ? AuthZenBinding.BadRequest(ForeignToken) : null;
        return requested is not null;
    }

    /// <summary>The page the token names, or the first one; null for a token that does not continue this search.</summary>
    private static PageRequest? Read<TRequest>(
        AuthZenPage? page, int most, bool asked, Func<AuthZenPage?, TRequest> requestWith)
    {
        // Only the token and the limit change from page to page, so a page with nothing else is as good as none.
        var rest = page is { Properties: not null } ? page with { Token = null, Limit = null } : null;
        var fingerprint = PageToken.Fingerprint(requestWith(rest));

        // No answer holds more than int.MaxValue results, so a larger limit asks for no less than that one.
        int? limit = page?.Limit is { } sent ? (int)Math.Min(sent, most) : null;

        return page?.Token is { Length: > 0 } token
            ? Continue(token, fingerprint, limit, most)
            : new PageRequest(Offset: 0, limit ?? most, asked, fingerprint);
    }

    /// <summary>Cuts the page out of the whole answer, or hands the whole answer over when there is none to cut.</summary>
    public static (IReadOnlyList<T> Window, AuthZenPageResult? Page) Cut<T>(IReadOnlyList<T> whole, PageRequest? page)
    {
        // A page the caller did not ask for is named only when the ceiling leaves something out.
        if (page is null || (!page.Asked && whole.Count <= page.Limit))
            return (whole, null);

        // AuthZEN 8.2 permits the result set to change between pages.
        var window = whole.Skip(page.Offset).Take(page.Limit).ToArray();
        var after = page.Offset + window.Length;

        return (window, new AuthZenPageResult(
            after < whole.Count ? PageToken.Issue(after, page.Limit, page.Fingerprint) : string.Empty,
            window.Length,
            whole.Count));
    }

    // The token keeps the limit, since the specification's own example (figure 17) sends the token alone, and it is not
    // signed, so the ceiling holds on the way back as well.
    private static PageRequest? Continue(string token, string fingerprint, int? limit, int most)
    {
        if (!PageToken.TryRead(token, fingerprint, out var offset, out var issued))
            return null;

        var carried = Math.Min(issued, most);
        return (limit ?? carried) == carried ? new PageRequest(offset, carried, Asked: true, fingerprint) : null;
    }

    private static IResult? Refuse(AuthZenPage? page)
        => page switch
        {
            { Properties: { ValueKind: not JsonValueKind.Object } }
                => AuthZenBinding.BadRequest("'page.properties' must be an object."),
            { Limit: < 0 } => AuthZenBinding.BadRequest("'page.limit' must not be negative."),
            _ => null,
        };
}
