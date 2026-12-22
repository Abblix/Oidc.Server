// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Security.Claims;
using System.Text.Json;

namespace Abblix.AuthZen.Server;

/// <summary>What a decision point is asked by a subject search: no subject identifier, unlike <see cref="AuthZenQuestion"/>.</summary>
/// <param name="Caller">The authenticated principal that presented the request, not interpreted by the binding.</param>
/// <param name="SubjectType">The type of subject searched.</param>
/// <param name="SubjectProperties">The attributes sent with the subject type, kept as sent.</param>
/// <param name="Action">The action, as bound.</param>
/// <param name="Resource">The resource, as bound.</param>
/// <param name="Context">The environment of the request (section 5.4), kept as sent.</param>
public sealed record SubjectSearchQuestion(
    ClaimsPrincipal Caller,
    string SubjectType,
    JsonElement? SubjectProperties,
    ActionName Action,
    Resource Resource,
    JsonElement? Context);
