// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Diagnostics.CodeAnalysis;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Utils;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Licensing;
using Abblix.Oidc.Server.Features.PairwiseIdentifiers;
using Abblix.Oidc.Server.Features.RandomGenerators;
using Abblix.Oidc.Server.Features.Storages;
using Abblix.Oidc.Server.Features.Tokens.Formatters;
using Abblix.Oidc.Server.Features.Tokens.Revocation;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Microsoft.Extensions.Options;

namespace Abblix.Oidc.Server.Features.Tokens;

/// <summary>
/// Manages refresh tokens, key components in OAuth 2.0 for extending authentication sessions without requiring
/// user re-authentication. This service handles the creation and validation of refresh tokens, supporting seamless
/// and secure user experiences by allowing access tokens to be renewed based on long-lived refresh tokens.
/// </summary>
/// <param name="clock">Time provider for token timestamps.</param>
/// <param name="tokenIdGenerator">Generator for unique token identifiers.</param>
/// <param name="jwtFormatter">Formatter for encoding JWTs.</param>
/// <param name="tokenRegistry">Registry for tracking token status.</param>
/// <param name="grantRevocation">Revokes the grant of a token another request has already spent.</param>
/// <param name="subjectTypeConverter">Converts the real subject to the client-facing subject (pairwise pseudonym
/// or real) on issuance, and opens it back when authorizing the token.</param>
/// <param name="options">OIDC configuration options, source of the refresh token's signing and encryption settings.
/// </param>
/// <param name="catalog">The catalog the tenant was resolved from, which the license counts it by.</param>
[SuppressMessage("SonarQube", "S107:Methods should not have too many parameters",
    Justification = "Every dependency is used: the token's clock, identifier, format, registry, grant revocation and subject each come from their own service, the server's options carry the service-token policy, and the catalog the licensing state the issuer claim is checked against.")]
public class RefreshTokenService(
	TimeProvider clock,
	ITokenIdGenerator tokenIdGenerator,
	IAuthServiceJwtFormatter jwtFormatter,
	ITokenRegistry tokenRegistry,
	GrantRevocation grantRevocation,
	ISubjectTypeConverter subjectTypeConverter,
	IOptions<OidcOptions> options,
	ITenantCatalog catalog) : IRefreshTokenService
{
	/// <inheritdoc />
	public bool Rotates(TenantDefinition tenant, JsonWebToken refreshToken, ClientInfo clientInfo)
		=> RefreshTokenRotationPolicy.Rotates(tenant, clientInfo, refreshToken.Payload);

	/// <inheritdoc />
	public async Task<bool> TrySpendAsync(TenantDefinition tenant, JsonWebToken refreshToken, ClientInfo clientInfo)
	{
		if (!Rotates(tenant, refreshToken, clientInfo) ||
		    refreshToken.Payload is not { JwtId: { } jwtId, ExpiresAt: { } expiresAt } payload)
		{
			return true;
		}

		// Marked Used, not Revoked: presenting it again, or losing the race to spend it, revokes the whole family (RFC
		// 9700 section 4.14.2).
		if (await tokenRegistry.TrySetStatusAsync(tenant, jwtId, JsonWebTokenStatus.Used, expiresAt))
			return true;

		await grantRevocation.RevokeAsync(tenant, payload, clientInfo);
		return false;
	}

	/// <summary>
	/// Generates a new refresh token based on the user's current authentication session and authorization context,
	/// optionally renewing an existing refresh token. This facilitates prolonged access without re-authentication,
	/// adhering to specified client policies for token expiration and renewal.
	/// </summary>
	/// <param name="tenant">The tenant the token is for.</param>
	/// <param name="authSession">The session details of the authenticated user, providing context for token issuance.
	/// </param>
	/// <param name="authContext">Contextual information from the authorization process, including scopes and
	/// client-specific settings.</param>
	/// <param name="clientInfo">Details of the client application requesting the token, used to apply appropriate
	/// token policies.</param>
	/// <param name="refreshToken">An existing refresh token to be renewed, if applicable. A new token is created
	/// if this is null or expired.</param>
	/// <param name="grantId">The family the new token joins, decided by the caller.</param>
	/// <returns>A task that results in a new or renewed <see cref="EncodedJsonWebToken"/> representing
	/// the refresh token, or null if the existing token cannot be renewed due to policy constraints or expiration.
	/// </returns>
	public async Task<EncodedJsonWebToken?> CreateRefreshTokenAsync(
		TenantDefinition tenant,
		AuthSession authSession,
		AuthorizationContext authContext,
		ClientInfo clientInfo,
		JsonWebToken? refreshToken,
		string grantId)
	{
		var now = clock.GetUtcNow();
		var issuedAt = refreshToken?.Payload.IssuedAt ?? now;
		if (Outlived(issuedAt, now, clientInfo.RefreshToken))
			return null;

		var expiresAt = CalculateExpiresAt(issuedAt, now, clientInfo.RefreshToken);

		// aud is this server, the only party a refresh token is presented to; its own type is a second guard (RFC 8725
		// section 3.12), as encryption is optional.
		var signing = options.Value.ServiceTokens.RefreshToken.Signing;

		var newToken = new JsonWebToken
		{
			Header =
			{
				Type = JwtTypes.RefreshToken,
				Algorithm = signing.Algorithm,
				KeyId = signing.KeyId,
			},
			Payload =
			{
				JwtId = tokenIdGenerator.GenerateTokenId(),
				IssuedAt = issuedAt,
				NotBefore = now,
				ExpiresAt = expiresAt,
				Issuer = LicenseChecker.CheckLicense(
					tenant.IssuerAsWritten(),
					tenant,
					catalog,
					authContext.ClientId),
				GrantId = grantId,
			},
		};
		authSession.ApplyTo(newToken.Payload);

		RefreshTokenResources.ApplyTo(authContext, newToken.Payload);

		// Pairwise subject and actors are sealed per sector, and opened again to reconstruct the grant.
		subjectTypeConverter.SealSubjects(tenant, newToken.Payload, clientInfo);

		var encoded = await jwtFormatter.FormatAsync(
			tenant,
			newToken,
			clientInfo,
			ServiceJwtEncryption.ForRefreshToken(options.Value));
		return new EncodedJsonWebToken(newToken, encoded);
	}

	/// <summary>
	/// Whether a refresh token family first issued at <paramref name="issuedAt"/> is past the lifetime
	/// <paramref name="options"/> give it now: the one answer to whether such a token may still be redeemed and whether
	/// it may be renewed.
	/// </summary>
	/// <remarks>
	/// The token's own expiry was computed under the options in force when it was issued, so a host shortening the
	/// client's absolute lifetime since leaves tokens whose expiry lies beyond the new ceiling.
	/// </remarks>
	private static bool Outlived(DateTimeOffset issuedAt, DateTimeOffset now, RefreshTokenOptions options)
		=> CalculateExpiresAt(issuedAt, now, options) < now;

	private static DateTimeOffset CalculateExpiresAt(
		DateTimeOffset issuedAt,
		DateTimeOffset now,
		RefreshTokenOptions options)
	{
		// The absolute ceiling is anchored to the original issuance (the first login), so the
		// session can never outlive AbsoluteExpiresIn no matter how often it is refreshed.
		var absoluteExpiresAt = issuedAt + options.AbsoluteExpiresIn;

		if (options.SlidingExpiresIn is { } slidingExpiresIn)
		{
			// Anchored to NOW, so each use extends the window; the absolute ceiling still caps it.
			var slidingExpiresAt = now + slidingExpiresIn;
			if (slidingExpiresAt < absoluteExpiresAt)
				return slidingExpiresAt;
		}

		return absoluteExpiresAt;
	}

	/// <summary>
	/// Validates and authorizes a provided refresh token, reconstructing the user's authentication session and
	/// authorization context. This method facilitates continued access by validating the refresh token's integrity
	/// and expiry, granting a new access token for continued use.
	/// </summary>
	/// <param name="tenant">The tenant the token is for.</param>
	/// <param name="refreshToken">The refresh token to be validated and authorized.</param>
	/// <param name="clientInfo">The client the token was issued for; its sector opens a pairwise subject back to
	/// the real subject.</param>
	/// <returns>A task that, upon successful validation, results in an <see cref="AuthorizedGrant"/>
	/// encapsulating the reconstituted authentication session and authorization context.</returns>
	public Task<Result<AuthorizedGrant, OidcError>> AuthorizeByRefreshTokenAsync(
		TenantDefinition tenant,
		JsonWebToken refreshToken, ClientInfo clientInfo)
	{
		// RFC 6749 section 5.2: invalid_grant for a refresh token that is "expired", here by the client's current
		// lifetime, before any token is issued from it
		if (refreshToken.Payload.IssuedAt is { } issuedAt &&
		    Outlived(issuedAt, clock.GetUtcNow(), clientInfo.RefreshToken))
		{
			return Task.FromResult<Result<AuthorizedGrant, OidcError>>(
				new OidcError(ErrorCodes.InvalidGrant, "The refresh token is past its client's refresh token lifetime"));
		}

		var authSession = refreshToken.Payload.ToAuthSession();
		var authContext = RefreshTokenResources.ToAuthorizationContext(refreshToken.Payload);

		// Opened from the pairwise pseudonyms, so the grant carries the real subject and actors that refresh and token
		// exchange work against.
		var real = subjectTypeConverter.Open(tenant, TokenSubjects.Of(refreshToken.Payload), clientInfo);
		if (real is null)
		{
			// The pairwise 'sub' did not open for this client (a foreign-sector or pre-change token): reject the
			// grant rather than faulting the refresh.
			return Task.FromResult<Result<AuthorizedGrant, OidcError>>(
				new OidcError(ErrorCodes.InvalidGrant, "The refresh token subject could not be resolved"));
		}

		// The family is not copied onto the grant: the token states it, and a copy could disagree or be left empty by a
		// host building the grant.
		return Task.FromResult<Result<AuthorizedGrant, OidcError>>(
			new RefreshTokenAuthorizedGrant(
				authSession with { Subject = real.Subject },
				authContext with { Actor = real.Actor },
				refreshToken));
	}
}
