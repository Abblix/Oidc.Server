// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Text.Json.Nodes;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Endpoints.Token.Grants;

namespace Abblix.Oidc.Server.Features.TokenExchange;

/// <summary>
/// The portable state extracted by an <see cref="ISubjectTokenResolver"/> from a wire-level
/// <c>subject_token</c>. Independent of the token's on-wire format -- JWT-based resolvers parse
/// the payload, opaque-token resolvers recover the equivalent fields from a previously stored
/// grant. The <see cref="TokenExchangeGrantHandler"/> consumes this record to
/// synthesise the new <see cref="AuthorizationContext"/> and
/// <see cref="UserAuthentication.AuthSession"/>.
/// </summary>
/// <param name="Subject">The end-user identifier the subject_token represents (RFC 7519 <c>sub</c>
/// claim or its opaque-token equivalent), the real one: a pairwise pseudonym is opened by the resolver, since the
/// issued token seals it for the client receiving it. Required.</param>
/// <param name="Issuer">The party that issued the subject_token, used as the
/// <c>IdentityProvider</c> on the synthesised <c>AuthSession</c> when <see cref="IdentityProvider"/>
/// is <c>null</c>. <c>null</c> when the resolver cannot determine it (e.g. opaque tokens without an
/// issuer field).</param>
/// <param name="Scope">Scopes the subject_token was granted. The grant handler intersects this
/// with any <c>scope</c> the client supplied in the exchange request.
/// An empty array is a token granted no scope, which the exchange cannot widen; <c>null</c> is a
/// subject_token that did not carry a scope claim and sets no bound.</param>
/// <param name="AuthorizationDetails">RFC 9396 <c>authorization_details</c> attached to the
/// subject_token, raw <see cref="JsonArray"/> so the byte-exact payload survives the exchange
/// into the issued token. <c>null</c> when the subject_token did not carry AD.</param>
public sealed record SubjectTokenContext(
    string Subject,
    string? Issuer,
    string[]? Scope,
    JsonArray? AuthorizationDetails)
{
    /// <summary>RFC 8693 section 4.1 <c>act</c> claim attached to the subject_token, every <c>sub</c> in the
    /// chain the real identifier of its actor: a resolver opens pairwise pseudonyms as it opens
    /// <see cref="Subject"/>, since the issued token seals them for the client receiving it. The exchanged
    /// token keeps this chain, nested under the new actor's <c>act</c> member when the request supplies an
    /// actor_token. <c>null</c> when the subject_token was not itself a delegation token.</summary>
    public JsonObject? Act { get; init; }

    /// <summary>
    /// The identity provider of the session the subject_token was issued from, carried into the exchanged
    /// token. <c>null</c> when the subject_token states none, as an ID token does; <see cref="Issuer"/>
    /// stands in for it then.
    /// </summary>
    public string? IdentityProvider { get; init; }

    /// <summary>
    /// The <c>client_id</c> the subject_token was originally issued to. The grant handler uses this
    /// to detect cross-client exchange attempts (Client B presenting a token issued to Client A),
    /// which is rejected by default to prevent a confused-deputy escalation. <c>null</c> when the
    /// resolver cannot determine the original client (e.g. opaque tokens without a client_id field
    /// or pre-cross-client-check tokens).
    /// </summary>
    public string? OriginalClientId { get; init; }

    /// <summary>
    /// The refresh token family the subject_token carries, so the exchanged token joins it and a revoked family
    /// refuses the exchanged token too (RFC 9700 section 4.14.2). The authority the exchange hands out comes from
    /// the subject_token, so it must not outlive the grant that token came from. <c>null</c> when the
    /// subject_token carries no family.
    /// </summary>
    public string? GrantId { get; init; }

    /// <summary>
    /// When the subject_token expires, so a token exchanged from it does not outlive it: an exchange hands on the
    /// authority of the subject_token and never extends it. <c>null</c> when the subject_token states no expiry.
    /// </summary>
    public DateTimeOffset? ExpiresAt { get; init; }

    /// <summary>
    /// For JWT-formatted subject_tokens, the value of the JWS <c>typ</c> header (e.g. <c>at+jwt</c>,
    /// <c>id+jwt</c>, <c>rt+jwt</c>), by which a resolver not told the URI the token was presented under has cross-type
    /// confusion detected -- a JWT minted as an id_token presented under <c>subject_token_type=access_token</c> is
    /// rejected even though both pass signature validation. A resolver reports a JWT without the header as
    /// <see cref="Abblix.Jwt.JsonWebTokenTypes.Jwt"/>. <c>null</c> means the subject_token is not a JWT, and no
    /// type is checked.
    /// </summary>
    public string? JwtTokenType { get; init; }

    /// <summary>
    /// The thumbprint of the DPoP key the subject_token is bound to (its <c>cnf.jkt</c>), which the client the token
    /// was issued to proves to exchange it. <c>null</c> when the subject_token is bound to no DPoP key.
    /// </summary>
    public string? ProofKeyThumbprint { get; init; }

    /// <summary>
    /// The SHA-256 thumbprint of the client certificate the subject_token is bound to (its <c>cnf.x5t#S256</c>), which
    /// the client the token was issued to presents to exchange it. <c>null</c> when the subject_token is bound to no
    /// certificate.
    /// </summary>
    public string? CertificateSha256Thumbprint { get; init; }

    /// <summary>
    /// The session the subject_token belongs to. The exchanged token joins it, so revoking that session refuses every
    /// token derived from it, however many exchanges stand between them. The library's own resolvers refuse a token
    /// naming no session rather than resolving it; <c>null</c> from a host's resolver gives the exchanged token a session
    /// of its own.
    /// </summary>
    public string? SessionId { get; init; }

    /// <summary>
    /// When the end user signed in to the session the subject_token belongs to. The exchanged token carries it rather
    /// than the moment of the exchange, which authenticated nobody and stands in only for a host's resolver leaving it
    /// <c>null</c>.
    /// </summary>
    public DateTimeOffset? AuthenticationTime { get; init; }

    /// <summary>
    /// The authentication context class that sign-in satisfied, carried into the exchanged token. <c>null</c> when the
    /// subject_token states none.
    /// </summary>
    public string? AuthContextClassRef { get; init; }

    /// <summary>
    /// The authentication methods that sign-in used, carried into the exchanged token. <c>null</c> when the
    /// subject_token states none.
    /// </summary>
    public ICollection<string>? AuthenticationMethodReferences { get; init; }

    /// <summary>
    /// The <c>act</c> claim of a token exchanged from this subject_token, with <paramref name="actor"/> acting where an
    /// actor_token was presented.
    /// </summary>
    /// <remarks>
    /// Delegation act chain (RFC 8693 section 4.1): when an actor_token was supplied, the new actor's act object names
    /// the actor's subject; any prior act chain inherited from the subject_token becomes the new actor's nested
    /// act.act, preserving the full delegation path. Without an actor_token the subject_token's own chain is kept as it
    /// is: a delegated token exchanged again still acts for somebody else, and only a subject_token carrying no act
    /// yields a token without one.
    /// </remarks>
    /// <param name="actor">The resolved actor_token, or null where none was presented.</param>
    public JsonObject? ActorChainWith(SubjectTokenContext? actor)
    {
        if (actor is null)
            return (JsonObject?)Act?.DeepClone();

        var actorClaim = new JsonObject { [IanaClaimTypes.Sub] = actor.Subject };
        if (Act is not null)
        {
            actorClaim[IanaClaimTypes.Act] = Act.DeepClone();
        }

        return actorClaim;
    }
}
