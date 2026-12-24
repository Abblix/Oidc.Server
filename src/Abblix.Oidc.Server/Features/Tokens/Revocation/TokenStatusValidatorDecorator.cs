// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Jwt;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Issuer;
using Abblix.Oidc.Server.Features.Storages;
using Abblix.Oidc.Server.Features.Tokens.Validation;
using Abblix.Utils;
using Microsoft.Extensions.DependencyInjection;

namespace Abblix.Oidc.Server.Features.Tokens.Revocation;

/// <summary>
/// Adds revocation checking to an existing <see cref="IJsonWebTokenValidator"/>: a token that has been
/// rotated, whose grant family was killed, or that a subject- or session-level cutoff reaches is refused
/// after the inner validator has accepted it.
/// </summary>
/// <remarks>
/// What refuses a token is <see cref="TokenStatusCheck"/>'s to decide.
/// </remarks>
/// <param name="tokenRegistry">The token registry used to check token status.</param>
/// <param name="cutoffChecker">Decides whether a revocation cutoff reaches this token.</param>
/// <param name="innerValidator">The inner validator for initial token validation.</param>
/// <param name="grantRevocation">Revokes the grant of a replayed refresh token.</param>
/// <param name="clientInfoProvider">Finds the client of a replayed refresh token, whose lifetimes say how long its
/// grant stays revoked; without it the grant is revoked until the replayed token expires.</param>
/// <param name="issuerProvider">Names this server, whose tokens alone can revoke a grant; without it every token
/// accepted by the inner validator can.</param>
[method: ActivatorUtilitiesConstructor]
public class TokenStatusValidatorDecorator(
	ITokenRegistry tokenRegistry,
	IRevocationCutoffChecker cutoffChecker,
	IJsonWebTokenValidator innerValidator,
	GrantRevocation grantRevocation,
	IClientInfoProvider? clientInfoProvider,
	IIssuerProvider? issuerProvider) : IJsonWebTokenValidator
{
	/// <summary>
	/// What this validator asks of the records, for a caller that asks it at a moment of its own.
	/// </summary>
	internal TokenStatusCheck StatusCheck { get; } = new(
		tokenRegistry, cutoffChecker, grantRevocation, clientInfoProvider, issuerProvider);

	/// <summary>
	/// Creates a validator that revokes the grant of a replayed refresh token until that token expires.
	/// </summary>
	/// <param name="tokenRegistry">The token registry used to check token status.</param>
	/// <param name="cutoffChecker">Decides whether a revocation cutoff reaches this token.</param>
	/// <param name="innerValidator">The inner validator for initial token validation.</param>
	public TokenStatusValidatorDecorator(
		ITokenRegistry tokenRegistry,
		IRevocationCutoffChecker cutoffChecker,
		IJsonWebTokenValidator innerValidator)
		: this(
			tokenRegistry,
			cutoffChecker,
			innerValidator,
			new GrantRevocation(tokenRegistry),
			clientInfoProvider: null,
			issuerProvider: null)
	{
	}

	/// <summary>
	/// Forwards the set of JWS signing algorithms accepted by the inner validator (RFC 7518 §3.1
	/// names such as <c>RS256</c>, <c>PS256</c>, <c>ES256</c>); revocation checking does not
	/// influence which algorithms are supported.
	/// </summary>
	public IEnumerable<string> SigningAlgorithmsSupported => innerValidator.SigningAlgorithmsSupported;

	/// <summary>
	/// Forwards the JWE key-management algorithms accepted by the inner validator; revocation checking
	/// does not influence which encryption algorithms are supported.
	/// </summary>
	public IEnumerable<string> EncryptionAlgorithmsSupported => innerValidator.EncryptionAlgorithmsSupported;

	/// <summary>
	/// Forwards the JWE content-encryption algorithms accepted by the inner validator; revocation checking
	/// does not influence which encryption algorithms are supported.
	/// </summary>
	public IEnumerable<string> EncryptionMethodsSupported => innerValidator.EncryptionMethodsSupported;

	/// <summary>
	/// Validates a JSON Web Token (JWT) and checks its revocation status.
	/// </summary>
	/// <param name="jwt">The JWT to be validated.</param>
	/// <param name="parameters">Validation parameters to use during validation.</param>
	/// <returns>
	/// A Result containing either a validated JsonWebToken or a JwtValidationError.
	/// If the token is revoked or already used, it returns a JwtValidationError.
	/// Otherwise, it returns the result from the inner validator.
	/// </returns>
	public async Task<Result<JsonWebToken, JwtValidationError>> ValidateAsync(
		string jwt,
		ValidationParameters parameters)
	{
		var result = await innerValidator.ValidateAsync(jwt, parameters);

		// Reading the records of a superseded token revokes its grant, and the inner validator, a host's own included,
		// need not know TokenTypes, so the type is judged first
		if (parameters.TokenTypes is { } tokenTypes)
			result = result.Bind(validated => JwtTypeValidator.Validate(validated, tokenTypes));

		if (!result.TryGetSuccess(out var token) ||
		    parameters is ReaderValidationParameters { RecordsReadBy: { } reader } && reader.ReadsTheRecordsOf(StatusCheck))
		{
			return result;
		}

		return await StatusCheck.CheckAsync(token, parameters.Options);
	}
}
