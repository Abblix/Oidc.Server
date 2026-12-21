// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Microsoft.Extensions.Logging;
using System.Diagnostics.CodeAnalysis;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Licensing;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.PairwiseIdentifiers;
using Abblix.Oidc.Server.Features.RandomGenerators;
using Abblix.Oidc.Server.Features.ResourceIndicators;
using Abblix.Oidc.Server.Features.Tokens.Formatters;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Features.UserInfo;
using Abblix.Utils;
using Microsoft.Extensions.Options;

namespace Abblix.Oidc.Server.Features.Tokens;

/// <summary>
/// Manages the lifecycle of access tokens for authenticated users, facilitating the creation of tokens with embedded
/// authorization details and the authentication of requests using these tokens. Utilizes issuer information,
/// current time, unique token identifiers, and JWT formatting to generate secure and compliant access tokens.
/// </summary>
/// <param name="clock">The service used to obtain the current time, ensuring accurate token expiration and
/// issuance timestamps.</param>
/// <param name="tokenIdGenerator">The service responsible for generating unique identifiers (jti) for each token,
/// enhancing security by enabling token revocation and tracking capabilities.</param>
/// <param name="serviceJwtFormatter">The formatter used for encoding the JSON Web Token (JWT), ensuring it meets
/// the standards required for secure transmission and validation.</param>
/// <param name="subjectTypeConverter">Converts the real subject to the client-facing subject (pairwise pseudonym
/// or real) on issuance, and opens it back when authenticating the token.</param>
/// <param name="options">OIDC configuration options, source of the access token's signing and encryption settings.
/// </param>
/// <param name="catalog">The catalog the tenant was resolved from, which the license counts it by.</param>
/// <param name="audienceKeys">Answers which encryption key, if any, the token's audience published, so the
/// token can be encrypted to the resource it is minted for.</param>
/// <param name="scopeClaims">Names the claims the user-information endpoint asks the host's provider for, which
/// decides whether the session's email address travels in the token.</param>
/// <param name="logger">Records an access token not issued for the key its audience publishes.</param>
[SuppressMessage("SonarQube", "S107:Methods should not have too many parameters",
    Justification = "Every dependency is used: the token's clock, identifier, format and subject each come from their own service, the server's options carry the service-token and authorization-details policy, the catalog the license counts the tenant by, the audience keys the encryption target, and the scope claims whether the session's email address travels in the token.")]
internal class AccessTokenService(
	TimeProvider clock,
	ITokenIdGenerator tokenIdGenerator,
	IAuthServiceJwtFormatter serviceJwtFormatter,
	ISubjectTypeConverter subjectTypeConverter,
	IOptions<OidcOptions> options,
	ITenantCatalog catalog,
	IAudienceKeyResolver audienceKeys,
	IScopeClaimsProvider scopeClaims,
	ILogger<AccessTokenService> logger) : IAccessTokenService
{
	/// <summary>
	/// Asynchronously generates a new access token incorporating the authentication session and authorization context
	/// of the user, along with client-specific settings. This token is crafted using standard JWT practices,
	/// ensuring it aligns with OAuth 2.0 and OpenID Connect requirements.
	/// </summary>
	/// <param name="tenant">The tenant the request is served at.</param>
	/// <param name="authSession">Details of the user's current authentication session, including subject and
	/// authentication time.</param>
	/// <param name="authContext">Context providing authorization details such as requested scopes and permissions.
	/// </param>
	/// <param name="clientInfo">Client-specific information, including token expiration settings and required JWT
	/// algorithms.</param>
	/// <param name="grantId">The refresh token family this access token belongs to, or <c>null</c>.</param>
	/// <param name="expiresNoLaterThan">The latest moment the token may expire, or <c>null</c> when only the client's
	/// access token lifetime bounds it.</param>
	/// <returns>A task that resolves to an <see cref="EncodedJsonWebToken"/>, representing the newly minted access
	/// token.</returns>
	/// <remarks>
	/// The generated access token includes a unique identifier and timestamps to manage its lifecycle. It also encodes
	/// the issuer's information, ensuring that the token can be validated against the issuing authority. This method
	/// leverages provided services to dynamically generate compliant tokens suited for various authorization needs.
	/// </remarks>
	public async Task<EncodedJsonWebToken> CreateAccessTokenAsync(
		TenantDefinition tenant,
		AuthSession authSession,
		AuthorizationContext authContext,
		ClientInfo clientInfo,
		string? grantId,
		DateTimeOffset? expiresNoLaterThan)
	{
		// aud is who reads the token (RFC 7519 section 4.1.3), client_id who asked (RFC 8693 section 4.3), sub who it
		// is about (RFC 9068 section 2.2). A token for another API must not open UserInfo.
		var issuedAt = clock.GetUtcNow();
		var signing = options.Value.ServiceTokens.AccessToken.Signing;

		var accessToken = new JsonWebToken
		{
			Header =
			{
				Type = JsonWebTokenTypes.AccessToken,
				Algorithm = signing.Algorithm,
				KeyId = signing.KeyId,
			},
			Payload =
			{
				JwtId = tokenIdGenerator.GenerateTokenId(),
				IssuedAt = issuedAt,
				NotBefore = issuedAt,
				ExpiresAt = expiresNoLaterThan is { } latest && latest < issuedAt + clientInfo.AccessTokenExpiresIn
					? latest
					: issuedAt + clientInfo.AccessTokenExpiresIn,
				Issuer = LicenseChecker.CheckLicense(
					tenant.IssuerAsWritten(),
					tenant,
					catalog,
					authContext.ClientId),
				GrantId = grantId,
			},
		};

		authSession.ApplyTo(accessToken.Payload);

		// The audience is settled once, so the payload and encryption agree on it; the scope follows it (RFC 8707
		// section 2.2).
		var audienceContext = authContext
			.WithDefaultResource(tenant.DefaultResourceIndicator)
			.NarrowedToItsResources(tenant);

		// Every resource server reads the claims, so the email travels only when UserInfo would ask the provider for
		// it; UserInfo rebuilds from this token, so nothing is lost.
		if (!ReleasesEmail(tenant, audienceContext))
		{
			accessToken.Payload.Email = null;
			accessToken.Payload.EmailVerified = null;
		}

		audienceContext.ApplyTo(accessToken.Payload);

		if (options.Value.FilterAuthorizationDetailsByLocation)
			accessToken.Payload.NarrowAuthorizationDetailsToAudience();

		// A pairwise client gets reversible per-sector pseudonyms in 'sub' and every 'act', which the server opens at
		// UserInfo, refresh and exchange.
		subjectTypeConverter.SealSubjects(tenant, accessToken.Payload, clientInfo);

		var encryption = await AudienceKeyRefusal.WithAudienceKeyAsync(
			ServiceJwtEncryption.ForAccessToken(options.Value), tenant, clientInfo, audienceContext, audienceKeys, logger);

		var encoded = await serviceJwtFormatter.FormatAsync(tenant, accessToken, clientInfo, encryption);

		return new EncodedJsonWebToken(accessToken, encoded);
	}

	/// <summary>
	/// Whether the user-information endpoint would ask the host's provider for the email address under
	/// <paramref name="authContext"/>, decided by the same scopes and requested claims as there.
	/// </summary>
	private bool ReleasesEmail(TenantDefinition tenant, AuthorizationContext authContext)
		=> scopeClaims
			.GetRequestedClaims(tenant, authContext.Scope, authContext.RequestedClaims?.UserInfo?.Select(claim => claim.Key))
			.Contains(IanaClaimTypes.Email, StringComparer.Ordinal);

	/// <summary>
	/// Validates the provided access token and extracts the associated authentication session and authorization context.
	/// This process authenticates the token bearer and retrieves their authorization details, enabling secure resource
	/// access.
	/// </summary>
	/// <param name="tenant">The tenant the token is for.</param>
	/// <param name="accessToken">The access token to be authenticated and analyzed.</param>
	/// <param name="clientInfo">The client the token was issued for; its sector opens a pairwise subject back to
	/// the real subject.</param>
	/// <returns>A task with the <see cref="AuthorizedGrant"/> (session and authorization context) on success, or an
	/// <see cref="OidcError"/> when a pairwise subject cannot be opened for this client so the caller rejects the
	/// token.</returns>
	/// <remarks>
	/// This method facilitates the secure validation of access tokens, ensuring that only tokens issued by the trusted
	/// authority and not tampered with are accepted. It decodes embedded claims to reconstruct the original
	/// authorization and authentication details, supporting secure and informed access control decisions.
	/// </remarks>
	public Task<Result<AuthorizedGrant, OidcError>> AuthenticateByAccessTokenAsync(
		TenantDefinition tenant,
		JsonWebToken accessToken,
		ClientInfo clientInfo)
	{
		var authSession = accessToken.Payload.ToAuthSession();
		var authorizationContext = accessToken.Payload.ToAuthorizationContext();

		// Pairwise subjects open with the client's sector; one that does not (another sector or format) rejects the
		// token instead of faulting.
		var result = subjectTypeConverter.Open(tenant, TokenSubjects.Of(accessToken.Payload), clientInfo)
			.FailIfNull(() => new OidcError(ErrorCodes.InvalidToken, "The access token subject could not be resolved for this client"))
			.MapSuccess(real => new AuthorizedGrant(
				authSession with { Subject = real.Subject },
				authorizationContext with { Actor = real.Actor }));

		return Task.FromResult(result);
	}
}
