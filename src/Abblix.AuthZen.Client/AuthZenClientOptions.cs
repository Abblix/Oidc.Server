// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

namespace Abblix.AuthZen.Client;

/// <summary>How the client reaches the decision point.</summary>
public sealed class AuthZenClientOptions
{
    /// <summary>
    /// The identifier of the decision point, whose metadata names the addresses. Either this or
    /// <see cref="Endpoints"/> is set.
    /// </summary>
    /// <remarks>Kept as text: section 9.2.3 compares it with the document exactly.</remarks>
    public string? PolicyDecisionPoint { get; set; }

    /// <summary>The addresses of the decision point's APIs, for a client that reads no metadata.</summary>
    public AuthZenEndpoints? Endpoints { get; set; }

    /// <summary>Whose signed metadata is trusted; without it, signed metadata is ignored (section 9.1.3).</summary>
    public SignedMetadataTrust? SignedMetadata { get; set; }

    /// <summary>
    /// How long fetched metadata is used when the response says nothing of its freshness. <c>max-age</c>, or without
    /// it Expires, each less Age, decides otherwise, up to a year, and <c>no-store</c> and <c>no-cache</c> forbid
    /// reuse; signed metadata never outlives its own expiry.
    /// </summary>
    public TimeSpan MetadataLifetime { get; set; } = TimeSpan.FromHours(1);

    internal static readonly TimeSpan LongestMetadataLifetime = TimeSpan.FromDays(365);

    /// <summary>How long one call may take; reading the metadata has as long again.</summary>
    /// <remarks>
    /// What the message handlers do for a call, such as obtaining a token, counts towards it. A credential passed in
    /// <see cref="AuthZenCallOptions.Authorization"/> is obtained before the call, so outside it. It must be positive
    /// and at most what a timer can wait, a little under fifty days: there is no way to turn it off, since the one
    /// reading of the metadata that several calls wait for has no other deadline.
    /// </remarks>
    public TimeSpan Timeout { get; set; } = TimeSpan.FromSeconds(10);

    internal static readonly TimeSpan LongestTimeout = TimeSpan.FromMilliseconds(uint.MaxValue - 1);

    /// <summary>
    /// Admits addresses without TLS. Section 11.1 requires the connection to be secured, so this is for a
    /// network that secures it by other means.
    /// </summary>
    public bool AllowHttp { get; set; }
}
