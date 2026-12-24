// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Jwt;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Utils;

namespace Abblix.Oidc.Server.Features.Tokens.Validation;

/// <summary>
/// Reads the tokens this server issued on behalf of an endpoint that takes only some of them.
/// </summary>
internal static class TokenReaderExtensions
{
	/// <summary>
	/// Validates <paramref name="jwt"/> and asks <paramref name="refuse"/> whether its reader takes it.
	/// </summary>
	/// <remarks>
	/// Presenting a superseded refresh token ends its grant (RFC 9700 section 4.14.2), which is for its own client to
	/// cause where refresh tokens are taken. So the reader is asked before the token's status; a validator the host
	/// registered in place of <see cref="AuthServiceJwtValidator"/> is asked for its own verdict first.
	/// </remarks>
	/// <param name="validator">Validates the tokens this server issued.</param>
	/// <param name="jwt">The token as presented.</param>
	/// <param name="options">What is validated.</param>
	/// <param name="refuse">The reason the reader does not take a token, or null when it does.</param>
	public static async Task<Result<JsonWebToken, JwtValidationError>> ValidateAsync(
		this IAuthServiceJwtValidator validator,
		string jwt,
		ValidationOptions options,
		Func<JsonWebToken, JwtValidationError?> refuse)
	{
		// The exact type, as a derived class may have put its own ValidateAsync behind the interface
		var result = validator.GetType() == typeof(AuthServiceJwtValidator)
			? await ((AuthServiceJwtValidator)validator).ReadAsync(jwt, options, refuse)
			: await validator.ValidateAsync(jwt, options);

		return result.TryGetSuccess(out var token) && refuse(token) is { } refusal ? refusal : result;
	}

	/// <summary>
	/// Whether <paramref name="token"/> says it was issued to a client other than <paramref name="clientInfo"/>.
	/// </summary>
	public static bool NamesAnotherClient(this JsonWebToken token, ClientInfo clientInfo)
		=> token.Payload.ClientId is { } clientId && clientId != clientInfo.ClientId;
}
