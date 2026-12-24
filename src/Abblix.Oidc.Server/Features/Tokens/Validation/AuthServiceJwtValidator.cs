// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Diagnostics.CodeAnalysis;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Features.Issuer;
using Abblix.Oidc.Server.Features.Licensing;
using Abblix.Oidc.Server.Features.Tokens.Revocation;
using Abblix.Utils;
using Microsoft.Extensions.DependencyInjection;

namespace Abblix.Oidc.Server.Features.Tokens.Validation;

/// <summary>
/// Validates JSON Web Tokens (JWTs) issued by the authentication service, ensuring they are authentic and compliant
/// with the expected issuer, audience, and cryptographic signatures.
/// </summary>
/// <param name="validator">The service used to perform the core JWT validation.</param>
/// <param name="issuerProvider">The provider used to resolve the expected issuer of the JWT, which is also the
/// only audience these tokens may name.</param>
/// <param name="serviceKeysProvider">The provider used to retrieve the cryptographic keys for signing and
/// decrypting tokens.</param>
/// <param name="statusCheck">Refuses a token revoked, rotated or cut off, where the core validator is not itself the
/// <see cref="TokenStatusValidatorDecorator"/> that does; with neither, whatever the core validator checks of that is
/// part of finding the token authentic.</param>
[method: ActivatorUtilitiesConstructor]
[method: SuppressMessage("Major Code Smell", "S3427:Method overloads with default parameter values should not overlap",
	Justification = "The container reads the default: a host registering no TokenStatusCheck still builds the validator.")]
public class AuthServiceJwtValidator(
	IJsonWebTokenValidator validator,
	IIssuerProvider issuerProvider,
	IAuthServiceKeysProvider serviceKeysProvider,
	TokenStatusCheck? statusCheck = null) : IAuthServiceJwtValidator, IAuthServiceJwtReader
{
	private readonly TokenStatusCheck? _statusCheck =
		validator is TokenStatusValidatorDecorator decorator ? decorator.StatusCheck : statusCheck;

	/// <summary>
	/// Creates a validator that leaves what is recorded about a token to the core validator.
	/// </summary>
	/// <param name="validator">The service used to perform the core JWT validation.</param>
	/// <param name="issuerProvider">The provider used to resolve the expected issuer of the JWT, which is also the
	/// only audience these tokens may name.</param>
	/// <param name="serviceKeysProvider">The provider used to retrieve the cryptographic keys for signing and
	/// decrypting tokens.</param>
	public AuthServiceJwtValidator(
		IJsonWebTokenValidator validator,
		IIssuerProvider issuerProvider,
		IAuthServiceKeysProvider serviceKeysProvider)
		: this(validator, issuerProvider, serviceKeysProvider, statusCheck: null)
	{
	}

	/// <summary>
	/// Asynchronously validates a JWT, checking its authenticity, issuer, audience, and cryptographic signatures.
	/// </summary>
	/// <param name="jwt">The JWT string to validate.</param>
	/// <param name="options">Validation options to apply. Defaults to <see cref="ValidationOptions.Default"/>.</param>
	/// <returns>
	/// A task representing the asynchronous validation operation, which yields a Result containing either a validated JsonWebToken or a JwtValidationError.
	/// </returns>
	public Task<Result<JsonWebToken, JwtValidationError>> ValidateAsync(string jwt, ValidationOptions options = ValidationOptions.Default)
		=> ValidateWholeAsync(jwt, tokenTypes: null, options);

	/// <summary>
	/// Validates a JWT, refusing one of a type the caller does not accept.
	/// </summary>
	/// <remarks>
	/// In a class derived from this one the token is validated by the member taking no types, as the class may have
	/// replaced it, so that member must not call this one.
	/// </remarks>
	/// <param name="jwt">The JWT string to validate.</param>
	/// <param name="tokenTypes">The token types the caller accepts.</param>
	/// <param name="options">Validation options to apply. Defaults to <see cref="ValidationOptions.Default"/>.</param>
	/// <returns>The validated token, or why it was refused.</returns>
	public async Task<Result<JsonWebToken, JwtValidationError>> ValidateAsync(
		string jwt,
		TokenTypePolicy tokenTypes,
		ValidationOptions options = ValidationOptions.Default)
	{
		if (GetType() == typeof(AuthServiceJwtValidator))
			return await ValidateWholeAsync(jwt, tokenTypes, options);

		// A derived class may have put its own ValidateAsync behind the interface
		var result = await ((IAuthServiceJwtValidator)this).ValidateAsync(jwt, options);
		return result.Bind(token => JwtTypeValidator.Validate(token, tokenTypes));
	}

	/// <inheritdoc/>
	public Task<Result<JsonWebToken, JwtValidationError>> ReadAuthenticAsync(
		string jwt,
		TokenTypePolicy tokenTypes,
		ValidationOptions options)
		=> ReadAuthenticOfAnyAsync(jwt, tokenTypes, options);

	/// <inheritdoc/>
	public Task<Result<JsonWebToken, JwtValidationError>> ReadRecordsAsync(
		JsonWebToken token,
		ValidationOptions options)
		=> _statusCheck is null
			? Task.FromResult<Result<JsonWebToken, JwtValidationError>>(token)
			: _statusCheck.CheckAsync(token, options);

	/// <summary>
	/// Runs both halves, of a token of any type where the caller states none.
	/// </summary>
	private async Task<Result<JsonWebToken, JwtValidationError>> ValidateWholeAsync(
		string jwt,
		TokenTypePolicy? tokenTypes,
		ValidationOptions options)
	{
		var authentic = await ReadAuthenticOfAnyAsync(jwt, tokenTypes, options);
		if (!authentic.TryGetSuccess(out var token))
			return authentic;

		return await ReadRecordsAsync(token, options);
	}

	/// <summary>
	/// The first half, of a token of any type where the caller states none.
	/// </summary>
	private async Task<Result<JsonWebToken, JwtValidationError>> ReadAuthenticOfAnyAsync(
		string jwt,
		TokenTypePolicy? tokenTypes,
		ValidationOptions options)
	{
		var result = await validator.ValidateAsync(jwt, new ReaderValidationParameters
		{
			RecordsReadBy = _statusCheck,
			Options = options,
			TokenTypes = tokenTypes,
			ValidateIssuer = ValidateIssuerAsync,
			ValidateAudience = ValidateAudienceAsync,
			ResolveIssuerSigningKeys = _ => serviceKeysProvider.GetSigningKeys(),
			ResolveTokenDecryptionKeys = _ => serviceKeysProvider.GetEncryptionKeys(true),

			// No profile tolerance here, and the absence is a decision. These are tokens this
			// server issued and reads back, so the freshness a profile bounds is not the
			// question: a tolerance tight enough for a third party would turn one node running
			// ahead of another into a refusal of this server's own refresh token, which is an
			// operational hazard rather than the requirement.
		});

		// A host's core validator need not know TokenTypes, so the type is judged here as well
		return tokenTypes is null ? result : result.Bind(token => JwtTypeValidator.Validate(token, tokenTypes));
	}

	/// <summary>
	/// Validates the issuer of the JWT against the expected issuer.
	/// </summary>
	/// <param name="issuer">The issuer value to validate.</param>
	/// <returns>A task that yields true if the issuer is valid, otherwise false.</returns>
	private Task<bool> ValidateIssuerAsync(string issuer)
	{
		var result = issuer == issuerProvider.GetIssuer();
		if (result)
		{
			LicenseChecker.CheckIssuer(issuer);
		}

		return Task.FromResult(result);
	}

	/// <summary>
	/// Validates the audience of the JWT by checking whether it names this service or any known client.
	/// </summary>
	/// <param name="audiences">A collection of audience values to validate.</param>
	/// <returns>A task that yields true if any of the audience values are valid, otherwise false.</returns>
	/// <remarks>
	/// The issuer is the only acceptable audience. Registration and initial access tokens round-trip here naming it,
	/// and an access token whose request named no resource carries the issuer for the same reason, since RFC 9068
	/// Section 4 has a resource server reject a token whose audience does not name it. A reader whose token may be
	/// addressed to somebody else, such as a refresh token issued by 2.4, whose audience holds its grant's resources
	/// (<see cref="RefreshTokenResources"/>), does not ask for this check
	/// (<see cref="ServiceTokenValidation.AnyAudience"/>).
	/// <para>
	/// A client identifier is deliberately not accepted. An audience names the party meant to consume the
	/// token, and a client is the party that asked for it. The one token type that legitimately carries a
	/// client identifier there is the ID token (OpenID Connect Core 1.0 Section 2), which is why the
	/// <c>id_token_hint</c> path checks its audience itself rather than through this method.
	/// </para>
	/// A token minted for a named resource names that resource, so it is not valid here either - which is what
	/// keeps a token issued for somebody else's API from opening this service's own endpoints.
	/// </remarks>
	private Task<bool> ValidateAudienceAsync(IEnumerable<string> audiences)
	{
		var issuer = issuerProvider.GetIssuer();
		return Task.FromResult(audiences.Contains(issuer, StringComparer.Ordinal));
	}
}
