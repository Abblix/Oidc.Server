// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Utils;

namespace Abblix.Oidc.Server.Features.TokenExchange;

/// <summary>
/// Matches the type a resolver reports for a token against the token type URI the token was presented under, for a
/// resolver that is not told the URI.
/// </summary>
internal static class ReportedTokenType
{
	/// <summary>
	/// <paramref name="context"/> when its token may be presented under <paramref name="tokenType"/>, otherwise the
	/// refusal.
	/// </summary>
	/// <remarks>
	/// An access and a refresh token carry the type of their own, an ID token none that names another kind of token, and
	/// any other URI leaves the type to the resolver. A token that is not a JWT reports none, and is not judged.
	/// </remarks>
	public static Result<SubjectTokenContext, OidcError> Judge(SubjectTokenContext context, string tokenType)
	{
		var reported = context.JwtTokenType;
		var accepted = string.IsNullOrEmpty(reported) || tokenType switch
		{
			TokenExchangeTokenTypes.AccessToken => JwtTypeName.Matches(reported, JsonWebTokenTypes.AccessToken),
			TokenExchangeTokenTypes.RefreshToken => JwtTypeName.Matches(reported, JwtTypes.RefreshToken),
			TokenExchangeTokenTypes.IdToken => JwtTypes.IsPermitted(reported),
			_ => true,
		};

		return accepted
			? context
			: new OidcError(ErrorCodes.InvalidRequest, $"The token is not of the declared type '{tokenType}'.");
	}
}
