// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Jwt;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Storages;

namespace Abblix.Oidc.Server.Features.Tokens.Revocation;

/// <summary>
/// Revokes the grant a refresh token was issued under, so every refresh token issued under it is refused.
/// </summary>
/// <remarks>
/// The mark lasts until the last moment any refresh token of the grant could still be valid, not until the expiry of
/// the token that revoked it: a token issued later under the same grant expires later, and would be accepted again
/// once a shorter mark was forgotten. Every refresh token of a grant carries the grant's first issuance as its issue
/// time, and none outlives that by more than its client's absolute refresh token lifetime. The presented token's own
/// expiry is the floor, for a client whose lifetimes were shortened since.
/// </remarks>
internal static class GrantRevocation
{
	/// <summary>
	/// Revokes the grant <paramref name="refreshToken"/> was issued under; a token naming no grant revokes nothing.
	/// </summary>
	/// <param name="tokenRegistry">Records the grant as revoked.</param>
	/// <param name="refreshToken">The payload of a refresh token of the grant.</param>
	/// <param name="client">The client the token was issued to, whose lifetimes bound the grant's tokens, or null
	/// where it is not known.</param>
	public static async Task RevokeGrantAsync(
		this ITokenRegistry tokenRegistry,
		JsonWebTokenPayload refreshToken,
		ClientInfo? client)
	{
		if (GrantOf(refreshToken, client) is var (grantId, expiresAt))
			await tokenRegistry.SetStatusAsync(grantId, JsonWebTokenStatus.Revoked, expiresAt);
	}

	/// <summary>
	/// The grant <paramref name="refreshToken"/> was issued under, recorded as a token is: what the registry revokes it
	/// by, and the last moment any refresh token of it could still be valid. Null for a token naming no grant.
	/// </summary>
	/// <param name="refreshToken">The payload of a refresh token of the grant.</param>
	/// <param name="client">The client the token was issued to, or null where it is not known.</param>
	public static TokenInfo? GrantOf(JsonWebTokenPayload refreshToken, ClientInfo? client)
	{
		if (refreshToken is not { GrantId: { } grantId, ExpiresAt: { } expiresAt })
			return null;

		return client is not null &&
		       refreshToken.IssuedAt + client.RefreshToken.AbsoluteExpiresIn is { } lastValidMoment &&
		       lastValidMoment > expiresAt
			? new TokenInfo(grantId, lastValidMoment)
			: new TokenInfo(grantId, expiresAt);
	}
}
