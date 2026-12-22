// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

namespace Abblix.AuthZen.Server;

/// <summary>A transport-level refusal of a question (section 10.1.2): a status and an error message string.</summary>
/// <param name="StatusCode">
/// One of the error codes of section 10.1.2, table 2 - typically 400 for a request this decision point
/// cannot read and 403 for one it will not consider.
/// </param>
/// <param name="Message">The error message string the binding writes as the body.</param>
public sealed record PdpRefusal(int StatusCode, string Message);
