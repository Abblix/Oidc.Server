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
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Licensing;
using Abblix.Oidc.Server.Features.LogoutNotification;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.Tokens.Formatters;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Features.UserInfo;
using Abblix.Oidc.Server.Model;
using Abblix.Utils;

namespace Abblix.Oidc.Server.Features.Tokens;

/// <summary>
/// Facilitates the creation and management of identity tokens as part of the OpenID Connect authentication flow.
/// This service constructs identity tokens that encapsulate the authenticated user's identity, adhering to
/// OpenID Connect specifications. It integrates additional security by incorporating claims for token integrity
/// verification.
/// </summary>
/// <param name="catalog">The catalog the tenant was resolved from, which the license counts it by.</param>
/// <param name="clock">Provides the current UTC time, used to set the issued and expiration times of the identity
/// token.</param>
/// <param name="jwtFormatter">Handles the formatting and signing of the JSON Web Token, ensuring it meets
/// the security requirements for transmission.</param>
/// <param name="userClaimsProvider">Retrieves user-specific claims to be embedded in the identity token,
/// based on the authentication session and client's requested scopes and claims.</param>
internal class IdentityTokenService(ITenantCatalog catalog,
	TimeProvider clock,
	IClientJwtFormatter jwtFormatter,
	IUserClaimsProvider userClaimsProvider) : IIdentityTokenService
{
	/// <summary>
	/// Generates an identity token encapsulating the user's authenticated session, optionally embedding claims based on
	/// the provided authorization code and access token. This method crafts a token that includes standard claims,
	/// user-specific claims if required, and `c_hash` or `at_hash` to validate the authorization code and access token
	/// integrity.
	/// </summary>
	/// <param name="tenant">The tenant the request is served at.</param>
	/// <param name="request">What the token is issued from.</param>
	/// <returns>A task that resolves to an <see cref="EncodedJsonWebToken"/>, representing the identity token.
	/// </returns>
	/// <remarks>
	/// This implementation ensures the identity token complies with OpenID Connect specifications, facilitating secure
	/// user identification across services. It explicitly handles `c_hash` and `at_hash` creation, providing additional
	/// security checks for token integrity.
	/// </remarks>
	public async Task<Result<EncodedJsonWebToken, OidcError>?> CreateIdentityTokenAsync(
		TenantDefinition tenant,
		IdentityTokenRequest request)
	{
		var (authSession, authContext, clientInfo, includeUserClaims, authorizationCode, accessToken, state,
			pushBindings) = request;

		// OpenID Connect Core 1.0 section 5.5.1.1: a required acr the session cannot meet fails the authentication, so
		// no token states a level the request ruled out, whatever grant it comes from.
		if (!authContext.RequestedClaims.AcceptsAuthenticationLevel(authSession.AuthContextClassRef))
			return null;

		var scope = authContext.Scope;
		if (!includeUserClaims && !clientInfo.ForceUserClaimsInIdentityToken)
		{
			// OpenID Connect Core 1.0 section 5.4: with no access token (response_type id_token), these scopes' claims go
			// into the ID token; otherwise UserInfo returns them.
			scope = scope.Except([Scopes.Profile, Scopes.Email, Scopes.Address, Scopes.Phone]).ToArray();
		}

		// Read before the claims provider is handed the session: it is a host seam, and this is what the
		// id_token reports about how the end user authenticated.
		string[]? authenticationMethods = authSession.AuthenticationMethodReferences is { } methods
			? [..methods]
			: null;

		var userInfo = await userClaimsProvider.GetUserClaimsAsync(
			tenant,
			authSession,
			scope,
			authContext.RequestedClaims?.IdToken,
			clientInfo);

		if (userInfo == null)
			return null;

		var issuedAt = clock.GetUtcNow();

		var identityToken = new JsonWebToken
		{
			Header =
			{
				// No typ: OpenID Connect defines none for an ID token, and its absence is what tells an id_token_hint from
				// every typed token this server issues.
				Algorithm = clientInfo.IdentityTokenSignedResponseAlgorithm,
			},
			Payload = new JsonWebTokenPayload(userInfo)
			{
				IssuedAt = issuedAt,
				NotBefore = issuedAt,
				ExpiresAt = issuedAt + clientInfo.IdentityTokenExpiresIn,
				Issuer = LicenseChecker.CheckLicense(
					tenant.IssuerAsWritten(),
					tenant,
					catalog,
					authContext.ClientId),

				SessionId = SessionIdDisclosure.InIdentityToken(clientInfo) ? authSession.SessionId : null,
				AuthenticationTime = authSession.AuthenticationTime,
				AuthContextClassRef = authSession.AuthContextClassRef,
				AuthenticationMethodReferences = authenticationMethods,

				Audiences = [authContext.ClientId],
				Nonce = authContext.Nonce,
			},
		};

		// RFC 9396 is silent on the ID token, so copying authorization_details is a per-client opt-in, off by default
		// to keep identity and authorization apart.
		if (clientInfo.ForceAuthorizationDetailsInIdentityToken && authContext.AuthorizationDetails is { Count: > 0 })
		{
			identityToken.Payload.Json[IanaClaimTypes.AuthorizationDetails] = authContext.AuthorizationDetails.DeepClone();
		}

		AppendAdditionalClaims(
			identityToken,
			clientInfo.IdentityTokenSignedResponseAlgorithm,
			authorizationCode,
			accessToken,
			state,
			pushBindings);

		// A client with no key its registered encryption algorithm can encrypt to is refused by the caller, in its protocol
		var jwt = await jwtFormatter.FormatAsync(
			tenant,
			identityToken,
			clientInfo,
			ClientJwtEncryption.ForIdentityToken(clientInfo));

		return jwt.MapSuccess(encoded => new EncodedJsonWebToken(identityToken, encoded));
	}

	// Passed rather than read off the nullable header, so the compiler carries the guarantee.
	private static void AppendAdditionalClaims(
		JsonWebToken identityToken,
		string signingAlgorithm,
		string? authorizationCode,
		string? accessToken,
		string? state,
		PushDeliveryBindings? pushBindings)
	{
		// OpenID Connect Core 1.0 sections 3.1.3.6 and 3.3.2.11: the left half of the digest paired with 'alg', shared
		// with the client package through Abblix.Jwt so both sides agree.
		AddHashClaim(identityToken, signingAlgorithm, IanaClaimTypes.CHash, authorizationCode);
		AddHashClaim(identityToken, signingAlgorithm, IanaClaimTypes.AtHash, accessToken);

		// FAPI 1.0 Part 2 sections 5.1.1 and 5.2.2.1: s_hash covers the state in the detached signature; added to any
		// ID token with a state, as an unused claim is ignored.
		AddHashClaim(identityToken, signingAlgorithm, IanaClaimTypes.SHash, state);

		if (pushBindings is null)
			return;

		// CIBA Core 1.0 section 10.3.1, push only: VERBATIM despite the hash wording, as the client matches the claim
		// against its identifier and the worked example carries it plain.
		identityToken.Payload[OidcClaimTypes.AuthenticationRequestId] = pushBindings.AuthenticationRequestId;

		// The refresh token's hash is a hash, by the same recipe as at_hash, and only when one is sent -
		// "In case a Refresh Token is sent to the Client".
		AddHashClaim(
			identityToken, signingAlgorithm, OidcClaimTypes.RefreshTokenHash, pushBindings.RefreshToken);
	}

	private static void AddHashClaim(
		JsonWebToken identityToken,
        string signingAlgorithm,
        string claimType,
        string? sourceValue)
	{
		if (!sourceValue.HasValue())
			return;

		// Null means the algorithm defines no hash ('none' or unknown): omit the claim, checked only when present.
		var hash = HashCalculator.Compute(signingAlgorithm, sourceValue);
		if (hash is not null)
			identityToken.Payload[claimType] = hash;
	}

}
