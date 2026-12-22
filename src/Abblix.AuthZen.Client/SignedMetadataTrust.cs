// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

using Abblix.Jwt;

namespace Abblix.AuthZen.Client;

/// <summary>Whose signature on the metadata of a decision point is trusted (sections 9.1.3 and 11.8).</summary>
public sealed class SignedMetadataTrust
{
    /// <summary>The <c>iss</c> claim the signed metadata must carry.</summary>
    public required string Issuer { get; init; }

    /// <summary>The issuer's public keys, obtained from the issuer and not from the document they verify.</summary>
    public required IReadOnlyCollection<JsonWebKey> Keys { get; init; }

    /// <summary>
    /// On, the default: refuses a document without signed metadata, and uses only the values the signature covers.
    /// Off, a document without signed metadata is used as it is, and signed values take precedence over the plain ones.
    /// </summary>
    public bool Required { get; init; } = true;
}
