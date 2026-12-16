// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Features.DPoP;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Endpoints.UserInfo.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Issuer;
using Abblix.Oidc.Server.Features.Licensing;
using Abblix.Oidc.Server.Features.Tokens;
using Abblix.Oidc.Server.Features.Tokens.Validation;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Model;
using Abblix.Utils;
using static Abblix.Oidc.Server.Model.UserInfoRequest;
using Abblix.Oidc.Server.Features.MultiTenancy;



namespace Abblix.Oidc.Server.Endpoints.UserInfo;

/// <summary>
/// Validates a UserInfo request: extracts the access token (per RFC 6750, either the
/// <c>Authorization: Bearer</c> header or the <c>access_token</c> form parameter, exactly one of them; one in the
/// query is ignored),
/// verifies its JWT signature and claims, asserts the <c>typ</c> header equals <c>at+jwt</c>, and
/// resolves the originating authentication session, authorization context and client.
/// </summary>
/// <param name="jwtValidator">Validates access-token JWTs issued by this authorization server.</param>
/// <param name="accessTokenService">Resolves an <see cref="Abblix.Oidc.Server.Features.UserAuthentication.AuthSession"/> and
/// <see cref="AuthorizationContext"/> from the access token.</param>
/// <param name="clientInfoProvider">Loads the <see cref="ClientInfo"/> for the token's client.</param>
/// <param name="dpopValidator">RFC 9449 section 7 DPoP resource-server-side validator that enforces the
/// proof-of-possession binding when the access token carries a <c>cnf.jkt</c> confirmation.</param>
/// <param name="mtlsValidator">RFC 8705 section 3 mutual-TLS resource-server-side validator that enforces
/// the certificate binding when the access token carries a <c>cnf.x5t#S256</c> confirmation.</param>
public class UserInfoRequestValidator(
	IAuthServiceJwtValidator jwtValidator,
	IAccessTokenService accessTokenService,
	IClientInfoProvider clientInfoProvider,
	IDPoPUserInfoValidator dpopValidator,
	IMtlsUserInfoValidator mtlsValidator) : IUserInfoRequestValidator
{
	/// <summary>
	/// Asynchronously validates a user information request and determines its validity based on
	/// the provided access token and request parameters.
	/// </summary>
	/// <param name="tenant">The tenant the request is served at.</param>
	/// <param name="userInfoRequest">The user info request to validate.</param>
	/// <param name="clientRequest">Additional client request information for contextual validation.</param>
	/// <returns>A <see cref="Task"/> representing the asynchronous operation,
	/// which upon completion will yield a <see cref="Result{ValidUserInfoRequest, AuthError}"/>.</returns>
	public async Task<Result<ValidUserInfoRequest, OidcError>> ValidateAsync(
		TenantDefinition tenant,
		UserInfoRequest userInfoRequest,
		ClientRequest clientRequest)
	{
		var tokenResult = ExtractAccessToken(userInfoRequest, clientRequest);
		if (tokenResult.TryGetFailure(out var tokenError))
			return tokenError;

		var jwtAccessToken = tokenResult.GetSuccess();

		// RFC 9068 sections 2.2 and 4: exp and typ at+jwt are required, and this protected resource accepts only its
		// own audience, the issuer (section 5, cross-JWT confusion). Profiles follow the token's client.
		var result = await jwtValidator.ValidateAsync(
			tenant, client: null, clientInfoProvider, jwtAccessToken,
			TokenTypePolicy.Exactly(JsonWebTokenTypes.AccessToken),
			ValidationOptions.Default | ValidationOptions.RequireExpirationTime);

		if (result.TryGetFailure(out var error))
			return new OidcError(ErrorCodes.InvalidToken, error.ToString());

		var token = result.GetSuccess();

		// Resolved before the proof, as this lookup only reads while the proof check spends its jti; its sector also
		// opens a pairwise 'sub' later.
		var clientId = token.Payload.ClientId;
		ClientInfo? clientInfo = null;
		if (clientId is null ||
		    !(await clientInfoProvider.FindClientAsync(tenant, clientId)).TryGetSuccess(out clientInfo))
		{
			return new OidcError(
				ErrorCodes.InvalidToken,
				$"The client '{clientId}' is not found");
		}

		// RFC 9449 section 7.1: the challenge answering a refusal names the algorithms a new proof may use, and from here
		// on they are those of the client the token names, whatever refuses the request
		var outcome = await ValidateForClientAsync(tenant, userInfoRequest, clientRequest, token, jwtAccessToken, clientInfo);
		return outcome.MapFailure(error =>
			error.NamingTheAlgorithmsOf(tenant, clientInfo) with { SecurityProfile = clientInfo.SecurityProfile });
	}

	/// <summary>
	/// The checks the token answers once the client it names is known: its binding, where it was sent, and what it was
	/// granted.
	/// </summary>
	private async Task<Result<ValidUserInfoRequest, OidcError>> ValidateForClientAsync(
		TenantDefinition tenant,
		UserInfoRequest userInfoRequest,
		ClientRequest clientRequest,
		JsonWebToken token,
		string jwtAccessToken,
		ClientInfo clientInfo)
	{

		// RFC 9449 section 7.1: cnf.jkt requires the DPoP scheme and a matching proof; checked before authentication,
		// so a bad DPoP token never probes sessions.
		var dpopError = await dpopValidator.ValidateAsync(tenant, clientInfo, clientRequest, token, jwtAccessToken);
		if (dpopError is not null)
			return dpopError;

		// RFC 8705 section 3: cnf.x5t#S256 must match the mutual-TLS certificate, independently of DPoP.
		var mtlsError = mtlsValidator.Validate(clientRequest, token);
		if (mtlsError is not null)
			return mtlsError;

		// A pairwise subject that does not open for this client (a foreign-sector or pre-change token) comes back as
		// an error rather than faulting, so it surfaces as a normal invalid_token rejection.
		return (await accessTokenService.AuthenticateByAccessTokenAsync(tenant, token, clientInfo))
			.Bind(grant => Authorize(userInfoRequest, grant, clientInfo));
	}

	/// <summary>
	/// Admits the grant the token opened to the UserInfo Endpoint, or says why its authorization falls short.
	/// </summary>
	/// <remarks>
	/// OpenID Connect Core 1.0 section 5.3: the endpoint "returns Claims about the authenticated End-User", so a token
	/// issued to the client itself, which names no end user, is refused as invalid_token before the openid scope is
	/// judged. The endpoint is called "using an Access Token obtained through OpenID
	/// Connect Authentication", which carries the openid scope. FAPI 2.0 Security Profile section 5.3.4 has the
	/// resource server verify the authorization "is sufficient for the requested resource access and otherwise return
	/// errors as in Section 3.1" of RFC 6750, which names that insufficient_scope.
	/// </remarks>
	private static Result<ValidUserInfoRequest, OidcError> Authorize(
		UserInfoRequest userInfoRequest,
		AuthorizedGrant grant,
		ClientInfo clientInfo)
	{
		if (ClientCredentialsSession.IsClientItself(grant.AuthSession.IdentityProvider))
		{
			return new OidcError(
				ErrorCodes.InvalidToken,
				"The access token was issued to the client itself and names no end user");
		}

		if (!grant.Context.Scope.Contains(Scopes.OpenId, StringComparer.Ordinal))
		{
			// RFC 6750 section 3.1: insufficient_scope "MAY include the "scope" attribute with the scope necessary to
			// access the protected resource"
			return new OidcError(
				ErrorCodes.InsufficientScope,
				$"The access token was not granted the '{Scopes.OpenId}' scope")
			{
				RequiredScope = Scopes.OpenId,
			};
		}

		return new ValidUserInfoRequest(userInfoRequest, grant.AuthSession, grant.Context, clientInfo);
	}

	/// <summary>
	/// Extracts the access token from exactly one source per RFC 6750 section 2: the <c>Authorization</c> header (Bearer or
	/// DPoP scheme) or the <c>access_token</c> parameter in the body; the two together are an invalid request, and a
	/// token in the query is never read (OAuth 2.1 section 5.1). Returns the typed
	/// <see cref="MissingAuthenticationError"/> when neither is present so the challenge builder omits error
	/// attributes.
	/// </summary>
	private static Result<string, OidcError> ExtractAccessToken(
		UserInfoRequest userInfoRequest,
		ClientRequest clientRequest)
	{
		// RFC 6750 section 3.1 and RFC 9449: two Authorization headers are invalid_request, decided first so a token
		// sent beside them is not read instead.
		if (clientRequest.HasMoreThanOneAuthorizationHeader)
			return Common.Validation.ErrorFactory.MoreThanOneAuthorizationHeader;

		// draft-ietf-oauth-v2-1-17 section 5.1, RFC 9700 section 4.3.2, FAPI: a token in the query is ignored,
		// so it is not even bound.
		var parameter = userInfoRequest.AccessTokenInForm;
		var authorizationHeader = clientRequest.AuthorizationHeader;
		if (authorizationHeader == null)
		{
			if (parameter is { } inForm)
				return inForm;

			// RFC 6750 section 3.1: a request with no authentication information at all gets a bare WWW-Authenticate
			// challenge - the typed marker tells the challenge builder to omit the error attributes
			return new MissingAuthenticationError(
				$"The access token must be passed via '{HttpRequestHeaders.Authorization}' header " +
				$"or '{Parameters.AccessToken}' parameter of the request body, but none of them specified");
		}

		// RFC 6750 section 3.1: a header and a body token together are invalid_request, decided before the scheme, as
		// such a request does not lack authentication.
		if (parameter != null)
			return new OidcError(
				ErrorCodes.InvalidRequest,
				$"The access token must be passed via '{HttpRequestHeaders.Authorization}' header " +
				$"or '{Parameters.AccessToken}' parameter, but not in both sources at the same time");

		// Only unknown schemes are refused here, as lacking authentication (RFC 6750 section 3.1); the DPoP binding is
		// checked after parsing (RFC 9449 section 7.1).
		if (!authorizationHeader.HasScheme(TokenTypes.Bearer) && !authorizationHeader.HasScheme(TokenTypes.DPoP))
			return new MissingAuthenticationError(
				$"The scheme name '{authorizationHeader.Scheme}' is not supported");

		// RFC 6750 section 2.1: the credentials are "Bearer" 1*SP b64token, so the scheme alone is a malformed request,
		// which section 3.1 names invalid_request, rather than a token found invalid
		if (authorizationHeader.Parameter == null)
			return new OidcError(
				ErrorCodes.InvalidRequest,
				$"The access token must be specified via '{HttpRequestHeaders.Authorization}' header");

		return authorizationHeader.Parameter;
	}
}
