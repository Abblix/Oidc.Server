// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ClientInformation;

namespace Abblix.Oidc.Server.Features.Tokens;

/// <summary>
/// Decides whether a client's refresh tokens rotate, that is, whether renewing one spends it.
/// </summary>
public static class RefreshTokenRotationPolicy
{
	/// <summary>
	/// Whether renewing <paramref name="refreshToken"/> of <paramref name="clientInfo"/> spends it.
	/// </summary>
	/// <param name="defaultSecurityProfile">The security profile of the server, which applies to a client naming none.
	/// </param>
	/// <param name="clientInfo">The client renewing its refresh token.</param>
	/// <param name="refreshToken">The payload of the refresh token presented for renewal.</param>
	/// <remarks>
	/// <see cref="RefreshTokenOptions.AllowReuse"/> and the profile reuse the tokens of a client, and
	/// <see cref="MustRotate"/> decides over both.
	/// </remarks>
	public static bool Rotates(
		ClientSecurityProfile defaultSecurityProfile, ClientInfo clientInfo, JsonWebTokenPayload refreshToken)
		=> (!clientInfo.RefreshToken.AllowReuse && !ProfileForbidsRotation(defaultSecurityProfile, clientInfo)) ||
		   MustRotate(clientInfo, refreshToken);

	/// <summary>
	/// Whether <paramref name="refreshToken"/> of <paramref name="clientInfo"/> rotates over the client's reuse setting
	/// and profile.
	/// </summary>
	/// <remarks>
	/// RFC 9700 section 2.2.2: "Refresh tokens for public clients MUST be sender-constrained or use refresh token
	/// rotation", and section 4.14.2 names the two ways. A public client's token bound to a DPoP key carries the key's
	/// thumbprint, and every refresh must present a proof of that key (RFC 9449 section 5). The decision is the presented
	/// token's binding, which a client's current registration does not change. A token bound to a certificate alone
	/// rotates as well.
	/// </remarks>
	internal static bool MustRotate(ClientInfo clientInfo, JsonWebTokenPayload refreshToken)
		=> clientInfo.ClientType == ClientType.Public &&
		   refreshToken is not { Confirmation.JwkThumbprint: { Length: > 0 } };

	/// <summary>
	/// Whether <paramref name="clientInfo"/> declares reuse while a refresh token issued to it can come without a DPoP
	/// binding, which <see cref="MustRotate"/> rotates.
	/// </summary>
	internal static bool DeclaresReuseWithoutDPoP(ClientInfo clientInfo)
		=> clientInfo is { ClientType: ClientType.Public, RequireDPoP: false, RefreshToken.AllowReuse: true };

	/// <summary>
	/// Whether the security profile <paramref name="clientInfo"/> is held to forbids rotating its refresh tokens.
	/// </summary>
	/// <remarks>
	/// FAPI 2.0 section 5.3.2.1 forbids rotation for a client held to it, because a confidential client with a
	/// sender-constrained token gains nothing from rotating while losing its session whenever it fails to store the
	/// token it was handed. The profile decides over the client's own policy, except for a client registered to
	/// receive tokens outside the token endpoint: the profile checks the binding only there, so such a client's
	/// tokens are not sender-constrained and the reason for dropping rotation does not hold.
	/// </remarks>
	private static bool ProfileForbidsRotation(ClientSecurityProfile defaultSecurityProfile, ClientInfo clientInfo)
		=> SecurityProfileRequirements.For(clientInfo, defaultSecurityProfile).ForbidRefreshTokenRotation &&
		   !ReceivesTokensOutsideTheTokenEndpoint(clientInfo);

	/// <summary>
	/// Whether <paramref name="clientInfo"/> is registered to receive an access token that no token request binds:
	/// one delivered by CIBA push, or one returned from the authorization endpoint for a response type that includes
	/// <c>token</c>.
	/// </summary>
	private static bool ReceivesTokensOutsideTheTokenEndpoint(ClientInfo clientInfo)
		=> clientInfo.BackChannelTokenDeliveryMode is BackchannelTokenDeliveryModes.Push ||
		   clientInfo.EffectiveResponseTypes.Any(responseType => responseType.Contains(ResponseTypes.Token));
}
