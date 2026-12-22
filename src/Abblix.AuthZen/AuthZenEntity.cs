// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Text.Json;

namespace Abblix.AuthZen;

/// <summary>
/// A subject or a resource as it arrives on the wire: a type, an identifier scoped to it, and whatever
/// attributes the caller attached (AuthZEN Authorization API 1.0, sections 5.1 and 5.2).
/// </summary>
/// <remarks>
/// Both keys are REQUIRED by the specification and both are nullable here: the refusal for a missing
/// one is written by the server as the error string the transport binding prescribes (section 10.1.2)
/// rather than as the framework's bare 400.
/// </remarks>
public sealed record AuthZenEntity
{
    /// <summary>The kind of entity; the identifier is unique within it.</summary>
    public string? Type { get; init; }

    /// <summary>The entity's identifier within its type.</summary>
    public string? Id { get; init; }

    /// <summary>Additional attributes, kept as sent: what they mean is the decision point's business.</summary>
    public JsonElement? Properties { get; init; }
}
