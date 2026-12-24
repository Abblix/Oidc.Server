// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Diagnostics.CodeAnalysis;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Model;
using Abblix.Utils;

namespace Abblix.Oidc.Server.Endpoints.Token.Grants;


/// <summary>
/// Strategy contract for resolving the <c>grant_type</c>-specific portion of an OAuth 2.0 token
/// request (RFC 6749 §4) into an <see cref="AuthorizedGrant"/>: an authentication session plus the
/// <see cref="AuthorizationContext"/> (subject, scope, resources, claims) that the issued tokens
/// will inherit. Each implementation advertises the grant types it owns via
/// <see cref="IGrantTypeInformer.GrantTypesSupported"/>.
/// </summary>
public interface IAuthorizationGrantHandler : IGrantTypeInformer
{
	/// <summary>
	/// Resolves the grant-specific input from <paramref name="request"/> (authorization code,
	/// refresh token, device code, client credentials, JWT assertion, etc.) into the
	/// <see cref="AuthorizedGrant"/> that will drive token issuance, or an <see cref="OidcError"/>
	/// such as <c>invalid_grant</c>, <c>authorization_pending</c>, or <c>slow_down</c>.
	/// </summary>
	/// <param name="request">The token request (already authenticated against the client).</param>
	/// <param name="clientInfo">The authenticated client; used to enforce that the grant was
	/// issued to the same client that is now redeeming it.</param>
	[Obsolete("Implement and call the overload taking a CancellationToken. This one is kept so an existing " +
	          "implementation keeps working, and will be removed in the next major version.")]
	[SuppressMessage("Major Code Smell", "S1133:Deprecated code should be removed",
		Justification = "Removal is scheduled and tracked: the overload is kept only so a caller written against the pre-2.4 signature keeps working, and it goes in the next major version (#302).")]
	Task<Result<AuthorizedGrant, OidcError>> AuthorizeAsync(TokenRequest request, ClientInfo clientInfo)
		=> AuthorizeAsync(request, clientInfo, CancellationToken.None);

	/// <inheritdoc cref="AuthorizeAsync(TokenRequest, ClientInfo)"/>
	/// <param name="request">The token request (already authenticated against the client).</param>
	/// <param name="clientInfo">The authenticated client.</param>
	/// <param name="cancellationToken">
	/// Abandons the resolution when the caller stops waiting. CIBA holds this call open for the configured
	/// long-polling timeout, so a handler that never receives the token goes on polling storage for a client
	/// that disconnected. Resolving a device code or a backchannel authentication request does not spend it: that
	/// happens after the processor has issued tokens, so a client that gave up here can redeem it later.
	/// </param>
	/// <remarks>
	/// A handler that wraps another returns the grant it was handed, changed only through a <c>with</c> expression: a
	/// new <see cref="AuthorizedGrant"/> carries no record of what has to be spent, and the device code or the
	/// backchannel authentication request could be redeemed again.
	///
	/// This is the member an implementation provides. The obsolete overload above defaults to forwarding here,
	/// so a caller still holding the old signature keeps working, while an implementation that provided only
	/// the old one fails to compile rather than silently never receiving the token.
	/// <para>
	/// A grant the token request itself authorizes takes its resources from <see cref="TokenRequest.Resources"/>: a
	/// resource the request names that the grant does not hold refuses the request
	/// (<see cref="Validation.GrantNarrowingValidator"/>).
	/// </para>
	/// </remarks>
	Task<Result<AuthorizedGrant, OidcError>> AuthorizeAsync(
		TokenRequest request, ClientInfo clientInfo, CancellationToken cancellationToken);
}
