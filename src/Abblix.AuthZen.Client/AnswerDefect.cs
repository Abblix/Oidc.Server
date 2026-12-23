// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Text.Json;

namespace Abblix.AuthZen.Client;

/// <summary>What keeps a well-formed JSON body from answering its request; null when nothing does.</summary>
internal static class AnswerDefect
{
    private const string NoObject = "The response carries a result whose properties are not an object.";

    public static string? Of(IReadOnlyList<AuthZenDecision?>? answered, int asked, string? semantic)
    {
        if (answered is null || answered.Contains(null))
            return "The response lacks a decision.";

        // Section 7.1.2.1: a short-circuiting semantic returns at the item that stops the batch. An answer going on past
        // it does not say which decision is the last, and one that reads only the last could take a permit after a
        // denial.
        if (answered.SkipLast(1).Any(decision => Stops(decision!, semantic)))
            return $"The response goes on past the decision that stops a batch under {semantic}.";

        if (answered.Count == asked)
            return null;

        return answered.Count > 0 && answered.Count < asked && Stops(answered[^1]!, semantic)
            ? null
            : $"The response carries {answered.Count} decisions for {asked} evaluations.";
    }

    public static string? Of(IReadOnlyList<AuthZenEntity?>? found, string? type)
    {
        if (found is null || found.Any(entity => entity is not { Type.Length: > 0, Id.Length: > 0 }))
            return "The response lacks a result, or a result lacks its type or id.";

        if (found.Any(entity => entity!.Properties is { ValueKind: not JsonValueKind.Object }))
            return NoObject;

        // Section 8.3: only entities of the type searched for.
        return found.All(entity => string.Equals(entity!.Type, type, StringComparison.Ordinal))
            ? null
            : "The response carries a result of another type.";
    }

    public static string? Of(IReadOnlyList<AuthZenAction?>? found)
    {
        if (found is null || found.Any(action => action is not { Name.Length: > 0 }))
            return "The response lacks a result, or a result lacks its name.";

        return found.Any(action => action!.Properties is { ValueKind: not JsonValueKind.Object }) ? NoObject : null;
    }

    // Read as the last page, one without a token would pass off a part of the results as all of them.
    public static string? Of(AuthZenPageResult? page)
        => page is { NextToken: null } ? "The page of the response lacks its next_token." : null;

    private static bool Stops(AuthZenDecision decision, string? semantic) => semantic switch
    {
        AuthZenSemantics.DenyOnFirstDeny => !decision.Decision,
        AuthZenSemantics.PermitOnFirstPermit => decision.Decision,
        _ => false,
    };
}
