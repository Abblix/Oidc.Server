// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Text.Json.Nodes;

namespace Abblix.AuthZen.Server;

/// <summary>The unpaged answer to a resource search.</summary>
/// <param name="Resources">Every resource permitted, in an order that is the same on every call, since pages are cut from it.</param>
/// <param name="Context">What the decision point adds to the answer (section 8.3), or nothing.</param>
public sealed record ResourceSearchAnswer(IReadOnlyList<AuthZenEntity> Resources, JsonObject? Context);
