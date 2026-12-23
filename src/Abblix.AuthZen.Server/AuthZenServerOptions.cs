// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using Abblix.Jwt;
using Microsoft.AspNetCore.Http;

namespace Abblix.AuthZen.Server;

/// <summary>What a host says about the decision point it exposes.</summary>
public sealed class AuthZenServerOptions
{
    /// <summary>
    /// The decision point identifier (section 9.1.1): an <c>https</c> URL with no query and no fragment,
    /// under which the metadata document is published and which the document repeats verbatim.
    /// </summary>
    /// <remarks>
    /// The endpoints in the document are this identifier with the default paths appended, so it has to
    /// be an ADDRESS the surface answers at as well as a name: an identifier that only names the
    /// service - an audience nobody serves - would publish endpoints nobody answers, and nothing here
    /// would notice.
    /// </remarks>
    public required string PolicyDecisionPoint { get; set; }

    /// <summary>The most evaluations one batch (section 7) may carry; a larger one is refused as a 400.</summary>
    /// <remarks>
    /// Every item is a question the decision point answers and may record, and the whole batch rides
    /// on one request under one rate-limit permit - unbounded, a single request is as many decisions
    /// as the caller cares to name. The default is a ceiling for a screen's worth of questions; a host
    /// that batches more sets its own.
    /// </remarks>
    public int MaxEvaluations { get; set; } = DefaultMaxEvaluations;

    /// <summary>
    /// The most results one search answer carries, or null, the default, for no ceiling.
    /// </summary>
    /// <remarks>
    /// Section 8.2 lets a decision point answer with a part of the set, and section 11.7 asks it to protect itself.
    /// With a ceiling, a longer answer is cut into pages with a token even when the caller asked for none, and a larger
    /// limit is lowered to it, the limit being a maximum (section 8.2.1). A caller that ignores pages then misses
    /// results.
    /// </remarks>
    public int? MaxPageSize { get; set; }

    /// <summary>
    /// The URNs from the IANA registry of capabilities (section 12.3) this decision point has; published in the
    /// metadata as they are written here.
    /// </summary>
    public IList<string> Capabilities { get; } = [];

    /// <summary>
    /// The key that signs the metadata (section 9.1.3), with <see cref="PolicyDecisionPoint"/> as the
    /// issuer; null, the default, publishes it unsigned. The host publishes the public half.
    /// </summary>
    public JsonWebKey? MetadataSigningKey { get; set; }

    /// <summary>How long a caller may keep the metadata before it asks again (section 11.9).</summary>
    public TimeSpan MetadataLifetime { get; set; } = TimeSpan.FromHours(1);

    /// <summary>The path of the identifier, empty for an identifier that is a bare host.</summary>
    internal PathString IdentifierPath
        => new Uri(PolicyDecisionPoint) is { AbsolutePath: not "/" } identifier
            ? PathString.FromUriComponent(identifier)
            : PathString.Empty;

    /// <summary>A screen's worth of questions, with room to spare.</summary>
    public const int DefaultMaxEvaluations = 100;
}
