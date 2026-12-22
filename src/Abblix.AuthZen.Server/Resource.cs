// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Text.Json;

namespace Abblix.AuthZen.Server;

/// <summary>A resource that passed binding: both REQUIRED keys present (section 5.2).</summary>
public sealed record Resource(string Type, string Id, JsonElement? Properties);
