// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

namespace Abblix.AuthZen;

/// <summary>
/// Which required member of an entity or an action is missing, a blank value being missing (sections 5.1 to 5.3). Each
/// answers with the path of that member, or null when nothing is missing, for both sides to word their refusal.
/// </summary>
internal static class RequiredMembers
{
    /// <summary>A searched entity: only its type is required (sections 8.4.1 and 8.5.1).</summary>
    public static string? Typed(AuthZenEntity? entity, string member)
    {
        if (entity is null)
            return member;

        return string.IsNullOrWhiteSpace(entity.Type) ? $"{member}.type" : null;
    }

    /// <summary>A subject or a resource that is asked about: its type and its identifier.</summary>
    public static string? Identified(AuthZenEntity? entity, string member)
        => Typed(entity, member) ?? (string.IsNullOrWhiteSpace(entity!.Id) ? $"{member}.id" : null);

    public static string? Named(AuthZenAction? action, string member)
    {
        if (action is null)
            return member;

        return string.IsNullOrWhiteSpace(action.Name) ? $"{member}.name" : null;
    }
}
