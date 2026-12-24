// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Jwt;
using Abblix.Utils;

namespace Abblix.Oidc.Server.Features.Tokens.Validation;

/// <summary>
/// Reads tokens through a validator that does not tell the two halves apart: it validates the token whole, its records
/// included, where the token is read.
/// </summary>
/// <param name="validator">Validates the tokens this server issued.</param>
internal sealed class WholeTokenReader(IAuthServiceJwtValidator validator) : IAuthServiceJwtReader
{
	/// <summary>
	/// The reader of the tokens <paramref name="validator"/> validates.
	/// </summary>
	public static IAuthServiceJwtReader Of(IAuthServiceJwtValidator validator) => validator switch
	{
		// A class derived from the library's may have put its own ValidateAsync behind the interface
		AuthServiceJwtValidator when validator.GetType() != typeof(AuthServiceJwtValidator)
			=> new WholeTokenReader(validator),
		IAuthServiceJwtReader reader => reader,
		_ => new WholeTokenReader(validator),
	};

	/// <inheritdoc/>
	public Task<Result<JsonWebToken, JwtValidationError>> ReadAuthenticAsync(
		string jwt,
		TokenTypePolicy tokenTypes,
		ValidationOptions options)
		=> validator.ValidateAsync(jwt, tokenTypes, options);

	/// <inheritdoc/>
	public Task<Result<JsonWebToken, JwtValidationError>> ReadRecordsAsync(
		JsonWebToken token,
		ValidationOptions options)
		=> Task.FromResult<Result<JsonWebToken, JwtValidationError>>(token);
}
