// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Net;

namespace Abblix.AuthZen.Client;

/// <summary>
/// What came of a call to a decision point. A denied decision is an answer; every other case means that
/// nothing was decided, and an enforcement point permits nothing on it.
/// </summary>
/// <typeparam name="TAnswer">The body of a successful response.</typeparam>
public union AuthZenOutcome<TAnswer>(
    AuthZenOutcome<TAnswer>.Answered,
    AuthZenRefused,
    AuthZenTimedOut,
    AuthZenUnreachable,
    AuthZenMalformed,
    AuthZenUnsupported,
    AuthZenUndiscovered)
{
    /// <summary>The decision point answered.</summary>
    /// <param name="Answer">The answer, checked against the request it belongs to.</param>
    /// <param name="RequestId">The identifier the request carried.</param>
    public sealed record Answered(TAnswer Answer, string RequestId);
}

/// <summary>The decision point answered with an error status (section 10.1.2): the request was not evaluated.</summary>
/// <param name="StatusCode">The status.</param>
/// <param name="Message">The error message string; <see langword="null"/> when the body cannot be read as text.</param>
/// <param name="RequestId">The identifier the request carried.</param>
public sealed record AuthZenRefused(HttpStatusCode StatusCode, string? Message, string RequestId);

/// <summary>No answer came in time.</summary>
/// <param name="RequestId">The identifier the request carried.</param>
public sealed record AuthZenTimedOut(string RequestId);

/// <summary>The exchange failed in transport.</summary>
/// <param name="Failure">What the transport reported.</param>
/// <param name="RequestId">The identifier the request carried.</param>
public sealed record AuthZenUnreachable(HttpRequestException Failure, string RequestId);

/// <summary>A successful status came with a body that does not answer the request.</summary>
/// <param name="Defect">What is wrong with it.</param>
/// <param name="RequestId">The identifier the request carried.</param>
public sealed record AuthZenMalformed(string Defect, string RequestId);

/// <summary>The decision point has no endpoint for this operation, so nothing was sent.</summary>
public sealed record AuthZenUnsupported;
