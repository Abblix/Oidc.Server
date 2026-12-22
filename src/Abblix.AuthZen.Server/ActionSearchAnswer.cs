// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Text.Json.Nodes;

namespace Abblix.AuthZen.Server;

/// <summary>The unpaged answer to an action search: the actions, and whatever the decision point adds.</summary>
/// <param name="Actions">Every action permitted, in the order the decision point chooses to return them.</param>
/// <param name="Context">What the decision point adds to the answer (section 8.3), or nothing.</param>
public sealed record ActionSearchAnswer(IReadOnlyList<AuthZenAction> Actions, JsonObject? Context);
