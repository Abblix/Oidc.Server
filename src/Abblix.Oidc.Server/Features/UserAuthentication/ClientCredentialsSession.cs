// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Constants;

namespace Abblix.Oidc.Server.Features.UserAuthentication;

/// <summary>
/// The mark of a session, and of every token issued from it, that the client credentials grant opens for the client
/// itself, with no end user behind it.
/// </summary>
/// <remarks>
/// The grant writes the mark into <see cref="AuthSession.IdentityProvider"/>, which every token issued from the session
/// carries as <c>idp</c>, and a token exchange carries on from its subject token.
/// </remarks>
internal static class ClientCredentialsSession
{
    /// <summary>
    /// The identity provider of such a session.
    /// </summary>
    public const string IdentityProvider = GrantTypes.ClientCredentials;

    /// <summary>
    /// Whether a session or token with this identity provider is the client's own rather than an end user's.
    /// </summary>
    /// <param name="identityProvider">The session's identity provider, or a token's <c>idp</c> claim.</param>
    public static bool IsClientItself(string? identityProvider)
        => string.Equals(identityProvider, IdentityProvider, StringComparison.Ordinal);

    /// <summary>
    /// Whether a token is the client's own, one exchanged before the mark was carried included: that one names its
    /// issuer as the identity provider and its client as the subject.
    /// </summary>
    /// <param name="identityProvider">The token's identity provider.</param>
    /// <param name="subject">The token's subject, opened when the token carries a pairwise one.</param>
    /// <param name="token">The claims naming the token's issuer and client.</param>
    public static bool IsClientItself(string? identityProvider, string subject, JsonWebTokenPayload token)
        => IsClientItself(identityProvider) ||
           (identityProvider == token.Issuer && subject == token.ClientId);
}
