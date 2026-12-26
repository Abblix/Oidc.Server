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
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.Tokens;

namespace Abblix.Oidc.Server.Endpoints.Token;

/// <summary>
/// Builds the <see cref="TokenIssued"/> a token request is answered with from the access token minted for it.
/// </summary>
internal static class TokenIssuedFactory
{
	/// <summary>
	/// The response carrying the access token, before any derived token is added to it.
	/// </summary>
	public static TokenIssued Create(
		EncodedJsonWebToken accessToken,
		TimeSpan lifetime,
		AuthorizationContext authContext)
	{
		// RFC 9449 section 7.1: a DPoP-bound access token (cnf.jkt populated by the evaluator
		// from the proof key) advertises token_type "DPoP"; otherwise "Bearer".
		var tokenType = !string.IsNullOrEmpty(authContext.ProofKeyThumbprint)
			? TokenTypes.DPoP
			: TokenTypes.Bearer;

		return new TokenIssued(
			accessToken,
			tokenType,
			lifetime,
			new Uri(TokenExchangeTokenTypes.AccessToken))
		{
			// RFC 9396 section 7: read from the minted token, which location filtering may narrow below the context; cloned,
			// as the array belongs to that token's payload.
			AuthorizationDetails =
				accessToken.Token.Payload.Json[IanaClaimTypes.AuthorizationDetails] is JsonArray issued
					? (JsonArray)issued.DeepClone()
					: null,
		};
	}
}
