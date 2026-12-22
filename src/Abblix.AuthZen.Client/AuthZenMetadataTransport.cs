// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0. You may obtain a copy at
// http://www.apache.org/licenses/LICENSE-2.0

namespace Abblix.AuthZen.Client;

/// <summary>The HTTP transport the metadata of a decision point is read on.</summary>
/// <remarks>
/// Apart from the one that asks for decisions, so the credentials added there never go to the metadata address. Its
/// primary handler is configured as that one's is, following no redirect and keeping no cookie
/// (<see cref="AuthZenDecisionTransport.HttpClientName"/>).
/// </remarks>
public static class AuthZenMetadataTransport
{
    /// <summary>
    /// The name the client is registered under, published so a host can configure it without copying the string.
    /// </summary>
    public const string HttpClientName = "Abblix.AuthZen.Metadata";
}
