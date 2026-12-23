// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

namespace Abblix.AuthZen.Server;

/// <summary>A transport-level refusal of a question (section 10.1.2): a status and an error message string.</summary>
/// <remarks>A status that is no error (400 to 599) is refused here, since the answer would read as something else.</remarks>
/// <param name="StatusCode">
/// One of the error codes of section 10.1.2, table 2 - typically 400 for a request this decision point
/// cannot read and 403 for one it will not consider.
/// </param>
/// <param name="Message">The error message string the binding writes as the body.</param>
public sealed record PdpRefusal(int StatusCode, string Message)
{
    /// <summary>The error status, from 400 to 599.</summary>
    public int StatusCode { get; } = StatusCode is >= 400 and <= 599
        ? StatusCode
        : throw new ArgumentOutOfRangeException(
            nameof(StatusCode), StatusCode, "A refusal is an error status from 400 to 599.");
}
