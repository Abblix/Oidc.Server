// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Features.Storages;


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
    /// The refresh token family whose authority this grant exercises, so the tokens minted from it join that
    /// family and a revoked family refuses them (RFC 9700 section 4.14.2). Set by a grant handler that inherits
    /// one without holding the token that states it, as a token exchange does from its subject token; a
    /// <see cref="RefreshTokenAuthorizedGrant"/> states it in the token it carries instead, so it does not
    /// repeat it here. <c>null</c> where the grant exercises no such authority, in which case a grant issuing its
    /// first refresh token starts a family of its own. On a stored authorization code grant it is written back with
    /// <see cref="IssuedTokens"/> after the first redemption, naming the family that redemption founded, so a reuse of
    /// the code revokes the family (RFC 6749 section 4.1.2).
    /// </summary>
    public string? GrantId { get; init; }

    /// <summary>
    /// The latest moment an access token issued from this grant may expire, or <c>null</c> when only the client's
    /// access token lifetime bounds it. Set by a token exchange, so the exchanged token expires no later than the
    /// token it came from: an exchange never extends the authority it hands on.
    /// </summary>
    [NotStored("Set only by a token exchange, whose grant is never stored")]
    public DateTimeOffset? ExpiresNoLaterThan { get; init; }

    /// <summary>
    /// What this grant is redeemed with only once - the JWT Bearer assertion it is built from, the device code or the
    /// backchannel authentication request it was read from - spent once the request is answered with tokens, or
    /// <c>null</c> where the grant has nothing of the kind, or spends it otherwise.
    /// </summary>
    [NotStored("Spent by the token request reading the grant; a stored grant is read again with its own")]
    internal ISingleUseRedemption? Redemption { get; init; }

    /// <summary>
    /// Whether a JWT Bearer grant was created for a user of the host rather than for the subject its assertion names, so
    /// the host is asked about that user.
    /// </summary>
    [NotStored("Set only by a JWT Bearer grant, which is never stored")]
    internal bool NamesHostUser { get; init; }

    /// <summary>
    /// When the end user authorized this grant: when the authorization code was issued, or when the device
    /// authorization was approved. <c>null</c> for a grant built elsewhere, such as one a host writes for a CIBA
    /// request, which is then taken to be authorized when its session was authenticated.
    /// </summary>
    /// <remarks>
    /// A revocation of the end user at one client is measured against it at redemption, so a code issued before
    /// the revocation cannot found a refresh token family after it. The session's authentication cannot stand in
    /// for it in general: an end user consenting again in the same session would be refused for a consent they
    /// gave after the revocation.
    /// </remarks>
    public DateTimeOffset? AuthorizedAt { get; init; }
}
