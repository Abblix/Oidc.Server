// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

namespace Abblix.AuthZen.Client;

/// <summary>What keeps a well-formed JSON body from answering its request; null when nothing does.</summary>
internal static class AnswerDefect
{
    public static string? Of(IReadOnlyList<AuthZenDecision?>? answered, int asked, string? semantic)
    {
        if (answered is null || answered.Contains(null))
            return "The response lacks a decision.";

        if (answered.Count == asked)
            return null;

        return answered.Count > 0 && answered.Count < asked && StoppedAtLast(answered!, semantic)
            ? null
            : $"The response carries {answered.Count} decisions for {asked} evaluations.";
    }

    public static string? Of(IReadOnlyList<AuthZenEntity?>? found, string? type)
    {
        if (found is null || found.Any(entity => entity is not { Type.Length: > 0, Id.Length: > 0 }))
            return "The response lacks a result, or a result lacks its type or id.";

        // Section 8.3: only entities of the type searched for.
        return found.All(entity => string.Equals(entity!.Type, type, StringComparison.Ordinal))
            ? null
            : "The response carries a result of another type.";
    }

    public static string? Of(IReadOnlyList<AuthZenAction?>? found)
        => found is null || found.Any(action => action is not { Name.Length: > 0 })
            ? "The response lacks a result, or a result lacks its name."
            : null;

    // Read as the last page, one without a token would pass off a part of the results as all of them.
    public static string? Of(AuthZenPageResult? page)
        => page is { NextToken: null } ? "The page of the response lacks its next_token." : null;

    private static bool StoppedAtLast(IReadOnlyList<AuthZenDecision> answered, string? semantic)
    {
        var earlier = answered.Take(answered.Count - 1);

        return semantic switch
        {
            AuthZenSemantics.DenyOnFirstDeny => !answered[^1].Decision && earlier.All(one => one.Decision),
            AuthZenSemantics.PermitOnFirstPermit => answered[^1].Decision && !earlier.Any(one => one.Decision),
            _ => false,
        };
    }
}
