// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Features.UserAuthentication;


namespace Abblix.Oidc.Server.Endpoints.Token.Interfaces;

/// <summary>
/// The (authentication-session, authorization-context) pair from which the token endpoint mints
/// access, refresh and ID tokens. Produced by an <see cref="Grants.IAuthorizationGrantHandler"/> and
/// carried through token issuance.
/// </summary>
/// <param name="AuthSession">The user's authentication session (subject, sid, auth_time, idp).</param>
/// <param name="Context">The authorization decision (client_id, scope, resources, requested claims,
/// confirmation binding) inherited by the issued tokens.</param>
public record AuthorizedGrant(AuthSession AuthSession, AuthorizationContext Context)
{
    /// <summary>
    /// Tokens already issued from this grant. Tracked for the authorization-code reuse defense:
    /// if the same code is presented twice, every previously issued token is revoked by JTI.
    /// </summary>
    public TokenInfo[]? IssuedTokens { get; init; }

    /// <summary>
    /// What this grant is redeemed with only once - the device code or the backchannel authentication request it was
    /// read from - spent once the request is answered with tokens, or <c>null</c> where the grant has nothing of the
    /// kind, or spends it otherwise. A handler that wraps another passes it on by returning the grant it was handed, or
    /// a copy made with <c>with</c>.
    /// </summary>
    internal ISingleUseRedemption? Redemption { get; init; }

    /// <summary>
    /// The refresh token family whose authority this grant exercises, so the access token minted from it joins that
    /// family and a revoked family refuses it (RFC 9700 section 4.14.2). Set by a token exchange from its subject token;
    /// a <see cref="RefreshTokenAuthorizedGrant"/> states it in the token it carries instead, so it does not repeat it
    /// here. On a stored authorization code grant it is written back with <see cref="IssuedTokens"/> after the first
    /// redemption, naming the family that redemption founded, so a reuse of the code revokes the family (RFC 6749
    /// section 4.1.2). <c>null</c> where the grant exercises no such authority.
    /// </summary>
    public string? GrantId { get; init; }

    /// <summary>
    /// The latest moment an access token issued from this grant may expire, or <c>null</c> when only the client's
    /// access token lifetime bounds it. Set by a token exchange, so the exchanged token expires no later than the
    /// token it came from: an exchange never extends the authority it hands on.
    /// </summary>
    public DateTimeOffset? ExpiresNoLaterThan { get; init; }
}
