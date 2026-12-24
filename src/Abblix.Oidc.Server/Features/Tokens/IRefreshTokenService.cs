// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Utils;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.UserAuthentication;

namespace Abblix.Oidc.Server.Features.Tokens;

/// <summary>
/// Issues and consumes OAuth 2.0 refresh tokens (RFC 6749 §6) used to obtain renewed access
/// tokens without re-prompting the user. Implementations apply the configured absolute and
/// sliding expiration policies and may revoke the previous refresh token when reuse is
/// disallowed.
/// </summary>
public interface IRefreshTokenService
{
	/// <summary>
	/// Issues a refresh token for the supplied authentication session and authorization context.
	/// When <paramref name="refreshToken"/> is non-null the call represents a refresh-token
	/// rotation and the previous token may be revoked according to the client's policy. Returns
	/// <c>null</c> when expiration policies have already elapsed and no new token can be issued, or when
	/// another request has already spent the token this one renews.
	/// </summary>
	Task<EncodedJsonWebToken?> CreateRefreshTokenAsync(
		AuthSession authSession,
		AuthorizationContext authContext,
		ClientInfo clientInfo,
		JsonWebToken? refreshToken);

	/// <summary>
	/// Issues a refresh token for the supplied authentication session and authorization context, in the family the
	/// caller decided. When <paramref name="refreshToken"/> is non-null the call renews that token without spending it;
	/// the caller spends it with <see cref="TrySpendAsync"/> once the response is complete. Returns
	/// <c>null</c> when expiration policies have already elapsed and no new token can be issued.
	/// </summary>
	/// <remarks>
	/// The default issues through the overload without a family, which decides the family and spends the renewed token
	/// itself, so an implementation that overrides this member overrides <see cref="TrySpendAsync"/> with it.
	/// </remarks>
	/// <param name="authSession">The authentication session the token continues.</param>
	/// <param name="authContext">The authorization context the token carries.</param>
	/// <param name="clientInfo">The client the token is issued to.</param>
	/// <param name="refreshToken">The token being rotated, or <c>null</c> for the first token of a grant.</param>
	/// <param name="grantId">The family the new token joins. The caller decides it, because the access token
	/// issued in the same response belongs to the same family and is minted first.</param>
	Task<EncodedJsonWebToken?> CreateRefreshTokenAsync(
		AuthSession authSession,
		AuthorizationContext authContext,
		ClientInfo clientInfo,
		JsonWebToken? refreshToken,
		string grantId)
		=> CreateRefreshTokenAsync(authSession, authContext, clientInfo, refreshToken);

	/// <summary>
	/// Spends a refresh token that was renewed, so that a token the client's policy rotates renews once.
	/// </summary>
	/// <remarks>
	/// Called once every token of the response has been issued, so a failure on the way leaves the presented
	/// token unspent, and only when a new refresh token was issued for it. When another request has already
	/// spent the token, the grant is revoked as for any replay of a superseded token, because two presentations
	/// arriving together cannot be told from a replay. A token that does not rotate (<see cref="Rotates"/>) is
	/// left unspent. The default spends nothing, as an implementation without this member spends while it issues.
	/// </remarks>
	/// <param name="refreshToken">The refresh token presented for renewal.</param>
	/// <param name="clientInfo">The client renewing it, the one it was issued to, whose lifetimes bound the grant
	/// revoked on a replay.</param>
	/// <returns>True when the request may go on; false when the token had already been spent.</returns>
	Task<bool> TrySpendAsync(JsonWebToken refreshToken, ClientInfo clientInfo) => Task.FromResult(true);

	/// <summary>
	/// Whether renewing <paramref name="refreshToken"/> spends it. The token endpoint renews such a token for any scope
	/// the request names, so that it is spent. An implementation wrapping another passes the call on.
	/// </summary>
	/// <param name="refreshToken">The refresh token presented for renewal.</param>
	/// <param name="clientInfo">The client renewing it.</param>
	bool Rotates(JsonWebToken refreshToken, ClientInfo clientInfo) => false;

	/// <summary>
	/// Reconstructs the <see cref="AuthorizedGrant"/> represented by a previously issued refresh
	/// token, or returns an <see cref="OidcError"/> when the token cannot be honored.
	/// </summary>
	public Task<Result<AuthorizedGrant, OidcError>> AuthorizeByRefreshTokenAsync(
		JsonWebToken refreshToken,
		ClientInfo clientInfo);
}
