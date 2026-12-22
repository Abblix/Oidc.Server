// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Security.Claims;
using System.Text.Json;

namespace Abblix.AuthZen.Server;

/// <summary>
/// What a decision point is asked about: who is asking, on whose behalf, about what, and in what
/// environment - everything the wire carries except the action, which the evaluation names separately
/// and the search asks for.
/// </summary>
/// <param name="Caller">
/// The authenticated principal that presented the request. The binding does not interpret it; the
/// decision point does, and the first thing most will do is compare the subject with it.
/// </param>
/// <param name="Subject">The subject, as bound.</param>
/// <param name="Resource">The resource, as bound.</param>
/// <param name="Context">The environment of the request (section 5.4), kept as sent.</param>
public sealed record AuthZenQuestion(
    ClaimsPrincipal Caller,
    Subject Subject,
    Resource Resource,
    JsonElement? Context);
