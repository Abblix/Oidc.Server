// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common;
using Abblix.Jwt;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Features.Licensing;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.Tokens.Revocation;
using Abblix.Utils;
using Microsoft.Extensions.Options;

namespace Abblix.Oidc.Server.Features.Tokens.Validation;

/// <summary>
/// Validates JSON Web Tokens (JWTs) issued by the authentication service, ensuring they are authentic and compliant
/// with the expected issuer, audience, and cryptographic signatures.
/// </summary>
/// <param name="validator">The service used to perform the core JWT validation.</param>
/// <param name="catalog">The catalog the tenant was resolved from, which the license counts it by.</param>
/// <param name="serviceKeysProvider">The provider used to retrieve the cryptographic keys for signing and
/// decrypting tokens.</param>
/// <param name="statusCheck">Refuses a token revoked, rotated or cut off at the tenant it is validated for.</param>
/// <param name="oidcOptions">Supplies <see cref="OidcOptions.ReplicaClockSkew"/>, the drift between this server's
/// instances.</param>
public class AuthServiceJwtValidator(
	ProfiledJwtValidator validator,
	ITenantCatalog catalog,
	IAuthServiceKeysProvider serviceKeysProvider,
	TokenStatusCheck statusCheck,
	IOptions<OidcOptions> oidcOptions) : IAuthServiceJwtValidator, IAuthServiceJwtReader
{

	/// <summary>
	/// Asynchronously validates a JWT, checking its authenticity, issuer, audience, and cryptographic signatures.
	/// </summary>
	/// <param name="tenant">The tenant the token is for.</param>
	/// <param name="client">The client presenting the token, or null where none is known.</param>
	/// <param name="clients">The clients of the request being served, where a client the token names is looked
	/// up.</param>
	/// <param name="jwt">The JWT string to validate.</param>
	/// <param name="tokenTypes">The token types the caller accepts.</param>
	/// <param name="options">Validation options to apply. Defaults to <see cref="ValidationOptions.Default"/>.</param>
	/// <returns>
	/// A task representing the asynchronous validation operation, which yields a Result containing either a validated JsonWebToken or a JwtValidationError.
	/// </returns>
	public async Task<Result<JsonWebToken, JwtValidationError>> ValidateAsync(
		TenantDefinition tenant,
		ClientInfo? client,
		IClientInfoProvider clients,
		string jwt,
		TokenTypePolicy tokenTypes,
		ValidationOptions options = ValidationOptions.Default)
	{
		var authentic = await ReadAuthenticAsync(tenant, client, clients, jwt, tokenTypes, options);
		if (!authentic.TryGetSuccess(out var token))
			return authentic;

		return await ReadRecordsAsync(tenant, clients, token, options);
	}

	/// <inheritdoc/>
	public async Task<Result<JsonWebToken, JwtValidationError>> ReadAuthenticAsync(
		TenantDefinition tenant,
		ClientInfo? client,
		IClientInfoProvider clients,
		string jwt,
		TokenTypePolicy tokenTypes,
		ValidationOptions options)
	{
		// The profile of the client presenting the token where it is known, else the tenant's, so a token this server
		// signed or encrypted otherwise before that profile was in force is refused. Each JWE layer is recorded for
		// the client the token was issued to, known only once it is read
		var keyManagementAlgorithms = new List<string>();
		var result = await validator.ValidateAsync(
			SecurityProfileRequirements.For(tenant, client),
			jwt,
			new ValidationParameters
			{
				Options = options,
				TokenTypes = tokenTypes,
				// This reader accepts the server's own signatures, including tokens issued before a key rotation.
				// The requested token type, the client's profile and this issuer's signing keys still apply.
				TrustIssuerMlDsaKeys = true,
				ValidateIssuer = issuer => ValidateIssuerAsync(tenant, issuer),
				ValidateAudience = audiences => ValidateAudienceAsync(tenant, audiences),
				ResolveIssuerSigningKeys = _ => serviceKeysProvider.GetSigningKeys(tenant),
				ResolveTokenDecryptionKeys = _ => serviceKeysProvider.GetEncryptionKeys(tenant, true),

				// These are tokens this server issued and reads back, often on another instance whose clock lags
				// the issuing one, so a token dated a little ahead is still this server's own. Only that direction
				// is tolerated: the expiry the issuing instance set is a deadline no instance moves. A value above
				// a tenant's profile ceiling gets that tenant refused by ClockSkewCeilingCheck
				ClockSkew = new ClockSkew { Past = TimeSpan.Zero, Future = oidcOptions.Value.ReplicaClockSkew },
				ValidateKeyManagementAlgorithm = algorithm =>
				{
					keyManagementAlgorithms.Add(algorithm);
					return true;
				},
			});

		if (!result.TryGetSuccess(out var token))
			return result;

		if (await AlgorithmOutsideTheOwnersProfileAsync(tenant, client, clients, token, keyManagementAlgorithms) is { } algorithm)
		{
			return new JwtValidationError(
				JwtError.InvalidToken,
				$"The token uses {algorithm}, which the security profile of the client it was issued to does not admit");
		}

		// What is recorded about a refresh token, revoked, rotated or cut off, is kept for the tenant and creation it
		// was issued at, so one of another creation of this tenant, or of a version before 3.0, which names none,
		// would be judged against no records at all, at every endpoint that reads it. Refused before the records are
		// read, since a replay found there revokes the grant it belongs to.
		if (JwtTypeName.Matches(token.Header.Type, JwtTypes.RefreshToken) &&
		    !RefreshTokenTenant.Names(token.Payload, TenantKey.PartitionOf(tenant)))
		{
			return new JwtValidationError(JwtError.InvalidToken, "The refresh token does not name this tenant and creation");
		}

		return token;
	}

	/// <inheritdoc/>
	public Task<Result<JsonWebToken, JwtValidationError>> ReadRecordsAsync(
		TenantDefinition tenant,
		IClientInfoProvider clients,
		JsonWebToken token,
		ValidationOptions options)
		=> statusCheck.CheckAsync(tenant, clients, token, options);

	/// <summary>
	/// The algorithm of <paramref name="token"/> the profile of the client it was issued to does not admit, where that
	/// client is not the one presenting it, or none is known to present it; null otherwise.
	/// </summary>
	/// <remarks>
	/// A token one client holds may be presented by another - introspected by a resource server, exchanged on a
	/// delegation - and both clients' profiles bound how it may be processed, so the stricter wins. The presenter's
	/// profile was applied while validating; the owner's is known only from the token, so it is applied here. Where no
	/// presenter is known - a bearer access token at userinfo, an id_token_hint at end session - the owner's profile is
	/// the only one that bounds the token, and FAPI 2.0 section 5.4.1 holds the server to it "when creating or
	/// processing JWTs". The owner is the one <see cref="TokenOwnership.OwnerOf"/> names.
	/// <para>
	/// A registration access token is the exception: this server alone creates and reads it, and creates it under the
	/// tenant's profile (<see cref="Endpoints.DynamicClientManagement.RegistrationAccessTokenService"/>), which is
	/// what it is read under here as well. Holding it to the profile a host raised the managed client to would refuse
	/// every token the client was issued for its own registration.
	/// </para>
	/// </remarks>
	private static async Task<string?> AlgorithmOutsideTheOwnersProfileAsync(
		TenantDefinition tenant,
		ClientInfo? presenter,
		IClientInfoProvider clients,
		JsonWebToken token,
		List<string> keyManagementAlgorithms)
	{
		if (JwtTypeName.Matches(token.Header.Type, JwtTypes.RegistrationAccessToken) ||
		    token.OwnerOf() is not { } ownerId ||
		    ownerId == presenter?.ClientId)
		{
			return null;
		}

		if (!(await clients.FindClientAsync(tenant, ownerId)).TryGetSuccess(out var owner))
			return null;

		return SecurityProfileRequirements.For(tenant, owner).AlgorithmOutside(token, keyManagementAlgorithms);
	}

	/// <summary>
	/// Validates the issuer of the JWT against the expected issuer.
	/// </summary>
	/// <param name="tenant">The tenant the caller passes, which outside a request is the definition the tenant catalog returns.</param>
	/// <param name="issuer">The issuer value to validate.</param>
	/// <returns>A task that yields true if the issuer is valid, otherwise false.</returns>
	private Task<bool> ValidateIssuerAsync(TenantDefinition tenant, string issuer)
	{
		var result = tenant.IssuerIsNamedBy(issuer);
		if (result)
		{
			LicenseChecker.CheckIssuer(issuer, tenant, catalog);
		}

		return Task.FromResult(result);
	}

	/// <summary>
	/// Validates the audience of the JWT by checking whether it names this service or any known client.
	/// </summary>
	/// <param name="tenant">The tenant the caller passes, which outside a request is the definition the tenant catalog returns.</param>
	/// <param name="audiences">A collection of audience values to validate.</param>
	/// <returns>A task that yields true if any of the audience values are valid, otherwise false.</returns>
	/// <remarks>
	/// The issuer is the only acceptable audience. Registration and initial access tokens round-trip here naming it,
	/// and an access token whose request named no resource carries the issuer for the same reason, since RFC 9068
	/// Section 4 has a resource server reject a token whose audience does not name it. A reader whose token may be
	/// addressed to somebody else, such as a refresh token issued by 3.0, whose audience holds its grant's resources
	/// (<see cref="RefreshTokenResources"/>), does not ask
	/// for this check (<see cref="ServiceTokenValidation.AnyAudience"/>).
	/// <para>
	/// A client identifier is deliberately not accepted. An audience names the party meant to consume the
	/// token, and a client is the party that asked for it. The one token type that legitimately carries a
	/// client identifier there is the ID token (OpenID Connect Core 1.0 Section 2), which is why the
	/// <c>id_token_hint</c> path checks its audience itself rather than through this method.
	/// </para>
	/// A token minted for a named resource names that resource, so it is not valid here either - which is what
	/// keeps a token issued for somebody else's API from opening this service's own endpoints.
	/// </remarks>
	private static Task<bool> ValidateAudienceAsync(TenantDefinition tenant, IEnumerable<string> audiences)
	{
		return Task.FromResult(tenant.IssuerIsNamedByAny(audiences));
	}
}
