// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ClientInformation;

namespace Abblix.Oidc.Server.Features.Tokens;

/// <summary>
/// Decides which refresh tokens rotate whatever their client's reuse setting says.
/// </summary>
internal static class RefreshTokenRotationPolicy
{
	/// <summary>
	/// Whether <paramref name="refreshToken"/> of <paramref name="clientInfo"/> rotates over the client's reuse setting
	/// and profile.
	/// </summary>
	/// <remarks>
	/// RFC 9700 section 2.2.2: "Refresh tokens for public clients MUST be sender-constrained or use refresh token
	/// rotation", and section 4.14.2 names the two ways. A public client authenticates no token request, so only a DPoP
	/// key binds its refresh token: the token carries the key's thumbprint, and every refresh must present a proof of
	/// that key (RFC 9449 section 5). The decision is the presented token's binding, which a client's current
	/// registration does not change.
	/// </remarks>
	public static bool MustRotate(ClientInfo clientInfo, JsonWebTokenPayload refreshToken)
		=> clientInfo.ClientType == ClientType.Public &&
		   refreshToken is not { Confirmation.JwkThumbprint: { Length: > 0 } };

	/// <summary>
	/// Whether <paramref name="clientInfo"/> declares reuse while a refresh token issued to it can come without a DPoP
	/// binding, which <see cref="MustRotate"/> rotates.
	/// </summary>
	public static bool DeclaresReuseWithoutDPoP(ClientInfo clientInfo)
		=> clientInfo is { ClientType: ClientType.Public, RequireDPoP: false, RefreshToken.AllowReuse: true };
}
