// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using System.Net.Http.Headers;
using Abblix.Utils;

namespace Abblix.AuthZen.Client;

/// <summary>What one call to the decision point carries besides its question.</summary>
public sealed record AuthZenCallOptions
{
    /// <summary>
    /// The request identifier to send (section 10.1.3), in printable ASCII; without one, each call gets a new one of
    /// its own. Calls of one trace are correlated by the <c>traceparent</c> header <see cref="HttpClient"/> sends.
    /// </summary>
    public string? RequestId { get; init; }

    /// <summary>
    /// The <c>Authorization</c> header of this call, for a credential that differs from call to call. It goes on the
    /// request for the decision or the search only, never on the one for the metadata.
    /// </summary>
    /// <remarks>
    /// It is set before the HTTP message handlers run, so a handler may replace it, as with any
    /// <see cref="HttpClient"/>. Without it, the request goes out with whatever a handler or
    /// <see cref="HttpClient.DefaultRequestHeaders"/> sets, and a forgotten credential is not detected.
    /// </remarks>
    [Credential]
    public AuthenticationHeaderValue? Authorization { get; init; }

    /// <summary>The name of the type alone, so that printing the options cannot print the credential.</summary>
    public override string ToString() => nameof(AuthZenCallOptions);
}
