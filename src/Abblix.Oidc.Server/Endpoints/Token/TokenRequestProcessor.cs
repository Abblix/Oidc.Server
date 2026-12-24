// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Text.Json.Nodes;
using Abblix.Jwt;
using Abblix.Utils;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.RandomGenerators;
using Abblix.Oidc.Server.Features.Tokens;
using Abblix.Oidc.Server.Features.Tokens.Formatters;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;


namespace Abblix.Oidc.Server.Endpoints.Token;

/// <summary>
/// Default <see cref="ITokenRequestProcessor"/>: always issues an access token (RFC 6749 §5.1),
/// adds a refresh token when <c>offline_access</c> is in the granted scope (OIDC Core 1.0 section 11) and the client
/// may use a grant that redeems it,
/// and adds an ID token when <c>openid</c> is in scope (OIDC Core 1.0 §3.1.3.3, with <c>at_hash</c>
/// computed from the issued access token).
/// </summary>
/// <param name="accessTokenService">Issues access-token JWTs.</param>
/// <param name="refreshTokenService">Issues refresh-token JWTs, rolling the previous one for refresh-token grants.</param>
/// <param name="identityTokenService">Issues ID tokens.</param>
/// <param name="tokenContextEvaluator">Narrows scopes/resources and computes mTLS confirmation binding.</param>
/// <param name="grantIdGenerator">Starts a refresh token family for a grant that has none yet.</param>
[method: ActivatorUtilitiesConstructor]
public class TokenRequestProcessor(
	IAccessTokenService accessTokenService,
	IRefreshTokenService refreshTokenService,
	IIdentityTokenService identityTokenService,
	ITokenAuthorizationContextEvaluator tokenContextEvaluator,
	IGrantIdGenerator grantIdGenerator) : ITokenRequestProcessor
{
	/// <summary>
	/// Creates a processor starting refresh token families with identifiers of the default length.
	/// </summary>
	/// <param name="accessTokenService">Issues access-token JWTs.</param>
	/// <param name="refreshTokenService">Issues refresh-token JWTs, rolling the previous one for refresh-token grants.
	/// </param>
	/// <param name="identityTokenService">Issues ID tokens.</param>
	/// <param name="tokenContextEvaluator">Narrows scopes/resources and computes mTLS confirmation binding.</param>
	public TokenRequestProcessor(
		IAccessTokenService accessTokenService,
		IRefreshTokenService refreshTokenService,
		IIdentityTokenService identityTokenService,
		ITokenAuthorizationContextEvaluator tokenContextEvaluator)
		: this(
			accessTokenService,
			refreshTokenService,
			identityTokenService,
			tokenContextEvaluator,
			new GrantIdGenerator(Options.Create(new OidcOptions())))
	{
	}

	/// <summary>
	/// Asynchronously processes a valid token request, determining the necessary tokens to generate based on
	/// the request's scope and grant type. It generates an access token for every request and, depending on the scope,
	/// may also generate a refresh token and an ID token for OpenID Connect authentication.
	/// </summary>
	/// <param name="request">The validated token request containing client and authorization session information.
	/// </param>
	/// <returns>A task representing the asynchronous operation, yielding a <see cref="TokenIssued"/> containing
	/// the generated tokens, or an <see cref="OidcError"/> if processing fails.</returns>
	/// <remarks>
	/// Access tokens authorize clients for resource access; refresh tokens enable long-lived sessions by allowing
	/// new access tokens to be obtained without re-authentication; ID tokens provide identity information about
	/// the user, crucial for OpenID Connect authentication flows. This method ensures secure and compliant token
	/// generation.
	/// <para>
	/// The response is assembled in sequential steps, one token at a time: the access token, then the refresh token,
	/// then the ID token. That order is load-bearing - the ID token's push bindings read the refresh token
	/// minted in the step before. A renewal has no push bindings and issues the ID token before the refresh token,
	/// because an <see cref="IRefreshTokenService"/> without <see cref="IRefreshTokenService.TrySpendAsync"/> spends
	/// the presented token while it issues the next one.
	/// </para>
	/// </remarks>
	public async Task<Result<TokenIssued, OidcError>> ProcessAsync(ValidTokenRequest request)
	{
		var clientInfo = request.ClientInfo;

		var requestedContext = tokenContextEvaluator.EvaluateAuthorizationContext(request);

		var grantedContext = OfflineAccessIgnoredUnlessAllowed(clientInfo, requestedContext);

		// RFC 6749 sections 3.3, 5.1 and 5.2: a response cannot state an empty scope, so dropping every requested one
		// is invalid_scope.
		if (ClientNamedScope(request, requestedContext) && grantedContext.Scope is not { Length: > 0 })
		{
			return new OidcError(
				ErrorCodes.InvalidScope,
				"None of the requested scopes can be granted to this client for the resources the token is issued for.");
		}

		// RFC 8707 section 2.2. The library's validation refuses it earlier (GrantNarrowingValidator), a host's own may
		// not, and the token would then be issued for no resource at all
		if (request.Resources is { Length: > 0 }
			&& request.AuthorizedGrant.Context.Resources is { Length: > 0 }
			&& grantedContext.Resources is not { Length: > 0 })
		{
			return new OidcError(
				ErrorCodes.InvalidTarget,
				"The requested resource is not among the resources granted by the resource owner.");
		}

		var presentedRefreshToken =
			request.AuthorizedGrant is RefreshTokenAuthorizedGrant { RefreshToken: var refreshToken }
				? refreshToken
				: null;

		var mayIssueDerivedTokens = MayIssueDerivedTokens(request.Model.GrantType);
		var issuesRefreshToken = mayIssueDerivedTokens &&
		                         IssuesRefreshToken(clientInfo, grantedContext.Scope, presentedRefreshToken);

		var grantId = ResolveGrantId(request, presentedRefreshToken, issuesRefreshToken);

		var accessToken = await accessTokenService.CreateAccessTokenAsync(
			request.AuthorizedGrant.AuthSession,
			grantedContext,
			clientInfo,
			grantId,
			request.AuthorizedGrant.ExpiresNoLaterThan);

		// A token capped by an already expired subject token is refused: every resource server would reject it, and the
		// client could not tell why.
		var lifetime = LifetimeOf(accessToken.Token, clientInfo);
		if (lifetime <= TimeSpan.Zero)
		{
			return new OidcError(
				ExpiredGrantError(request.Model.GrantType),
				"The grant expired before a token could be issued under it.");
		}

		var response = CreateResponse(accessToken, lifetime, grantedContext);

		var issuesIdentityToken = mayIssueDerivedTokens && grantedContext.Scope.HasFlag(Scopes.OpenId);
		if (issuesIdentityToken &&
		    presentedRefreshToken is not null &&
		    await AddIdentityTokenAsync(response, request, grantedContext) is { } refusedRenewal)
		{
			return refusedRenewal;
		}

		if (issuesRefreshToken)
			await AddRefreshTokenAsync(response, request, grantedContext, presentedRefreshToken, grantId);

		// A host's own service may answer a rotating token another request has renewed with no token, and a token that
		// rotates is served once
		if (issuesRefreshToken &&
		    response.RefreshToken is null &&
		    presentedRefreshToken is not null &&
		    refreshTokenService.Rotates(presentedRefreshToken, clientInfo))
		{
			return new OidcError(ErrorCodes.InvalidGrant, "The refresh token can no longer be renewed");
		}

		// A completion of a CIBA request in push mode mints the ID token in a request the client's key set was not
		// judged in, so a refusal of that key set is answered here rather than thrown, before anything is spent
		if (issuesIdentityToken &&
		    presentedRefreshToken is null &&
		    await AddIdentityTokenAsync(response, request, grantedContext) is { } refusal)
		{
			return refusal;
		}

		// Spent last, once every token of the response is issued, so a failure to issue one leaves the presented
		// token unspent; the request losing the race to renew a single-use token hands over nothing it issued.
		if (!await TrySpendAsync(response, presentedRefreshToken, clientInfo))
			return new OidcError(ErrorCodes.InvalidGrant, "Token was already used");

		return response;
	}

	/// <summary>
	/// The error a grant expired before a token could be issued under it is refused with.
	/// </summary>
	/// <remarks>
	/// Under token exchange the grant is the subject token, and RFC 8693 section 2.2.2 answers a subject token that is
	/// invalid for any reason with <c>invalid_request</c>. Every other grant is answered as RFC 6749 section 5.2
	/// answers an expired grant, with <c>invalid_grant</c>.
	/// </remarks>
	private static string ExpiredGrantError(string? grantType) => grantType switch
	{
		GrantTypes.TokenExchange => ErrorCodes.InvalidRequest,
		_ => ErrorCodes.InvalidGrant,
	};

	/// <summary>
	/// The lifetime the minted access token carries, which is what <c>expires_in</c> reports.
	/// </summary>
	/// <remarks>
	/// Read from the token rather than from the client's configured lifetime, because a token obtained by exchange is
	/// cut short to its subject token's expiry, and a client told the full lifetime would keep presenting a token its
	/// resource server already refuses. A host's own service may state no such moments in the token it returns; the
	/// client's lifetime stands in for them then.
	/// </remarks>
	private static TimeSpan LifetimeOf(JsonWebToken accessToken, ClientInfo clientInfo)
		=> accessToken.Payload is { IssuedAt: { } issuedAt, ExpiresAt: { } expiresAt }
			? expiresAt - issuedAt
			: clientInfo.AccessTokenExpiresIn;

	/// <summary>
	/// Whether the client itself named the scopes the request is answered for: in the token request, or at the
	/// authorization step a code, a device code or a backchannel request comes from.
	/// </summary>
	private static bool ClientNamedScope(ValidTokenRequest request, AuthorizationContext context)
		=> request.Scope is { Length: > 0 } ||
		   context is { Scope.Length: > 0 } &&
		   request.Model.GrantType is GrantTypes.AuthorizationCode or GrantTypes.DeviceAuthorization or GrantTypes.Ciba;

	/// <summary>
	/// The context without <c>offline_access</c> for a client not allowed offline access or one that may not receive a
	/// refresh token (<see cref="ClientInfo.MayReceiveRefreshToken"/>), whichever grant brought it, so neither its
	/// access token nor the response scope carries offline access the client does not get: a grant taking its scope
	/// from the token request has no authorization request in front of it to ignore the scope there, and a token
	/// exchange inherits it from its subject token.
	/// </summary>
	private static AuthorizationContext OfflineAccessIgnoredUnlessAllowed(
		ClientInfo clientInfo,
		AuthorizationContext authContext)
	{
		if (!authContext.Scope.HasFlag(Scopes.OfflineAccess) ||
		    clientInfo.OfflineAccessAllowed == true && clientInfo.MayReceiveRefreshToken())
		{
			return authContext;
		}

		return authContext with { Scope = [.. authContext.Scope.Where(scope => scope != Scopes.OfflineAccess)] };
	}

	/// <summary>
	/// Whether a grant that may produce derived tokens adds a refresh token: one left with <c>offline_access</c> in
	/// its granted scope, or one renewing a presented refresh token that renewing spends.
	/// </summary>
	/// <remarks>
	/// The granted scope keeps <c>offline_access</c> only for a client allowed offline access that may receive a
	/// refresh token (<see cref="OfflineAccessIgnoredUnlessAllowed"/>), so a client that may redeem one neither through
	/// the refresh token grant nor through a token exchange is issued none, and RFC 6749 section 1.5 leaves issuing one
	/// to the server.
	/// <para>
	/// A token that rotates (RFC 9700 sections 2.2.2 and 4.14.2) is renewed, and so spent, for any scope the request
	/// names, a narrower one without <c>offline_access</c> included. The successor carries the scope of the presented
	/// token, since RFC 6749 section 6 has a new refresh token's scope "identical to that of the refresh token included
	/// by the client in the request".
	/// </para>
	/// </remarks>
	private bool IssuesRefreshToken(
		ClientInfo clientInfo,
		string[] grantedScope,
		JsonWebToken? presentedRefreshToken)
		=> grantedScope.HasFlag(Scopes.OfflineAccess) ||
		   (presentedRefreshToken != null && refreshTokenService.Rotates(presentedRefreshToken, clientInfo));

	/// <summary>
	/// Whether the grant type may produce a refresh token or an ID token besides its access token.
	/// </summary>
	/// <remarks>
	/// RFC 6749 section 4.4.3 forbids a refresh token for client_credentials, and an RFC 8693 token exchange
	/// returns neither a refresh token nor an ID token - the exchanged access token is the whole
	/// deliverable. Gate both derived-token branches by grant type so a stray offline_access or openid
	/// scope (inherited from a subject_token, or placed by the host in the client's AllowedScopes)
	/// cannot mint a credential these grants must never produce. All user-facing grants
	/// (authorization_code, refresh_token, password, CIBA, device_code, jwt-bearer) fall through unchanged.
	/// </remarks>
	private static bool MayIssueDerivedTokens(string grantType)
		=> grantType != GrantTypes.ClientCredentials &&
		   grantType != GrantTypes.TokenExchange;

	/// <summary>
	/// The refresh token family the issued tokens belong to, or null when there is none.
	/// </summary>
	/// <remarks>
	/// Decided before either token is minted, because both belong to the family and the access token
	/// is minted first: a replay that revokes the family (RFC 9700 section 4.14.2) then refuses the access
	/// tokens it produced as well as its refresh tokens. A grant that arrives with a family continues it,
	/// and a grant issuing its first refresh token starts one. A grant with no refresh token and no family
	/// of its own has none to revoke, so its access token carries none.
	/// A grant presenting a refresh token states its family in that token, which is what a rotation carries
	/// forward; any other grant states it on itself.
	/// </remarks>
	private string? ResolveGrantId(
		ValidTokenRequest request,
		JsonWebToken? presentedRefreshToken,
		bool issuesRefreshToken)
		=> presentedRefreshToken?.Payload.GrantId
		   ?? request.AuthorizedGrant.GrantId
		   ?? (issuesRefreshToken ? grantIdGenerator.GenerateGrantId() : null);

	/// <summary>
	/// The response carrying the access token, before any derived token is added to it.
	/// </summary>
	private static TokenIssued CreateResponse(
		EncodedJsonWebToken accessToken,
		TimeSpan lifetime,
		AuthorizationContext authContext)
	{
		// RFC 9449 section 7.1: a DPoP-bound access token (cnf.jkt populated by the evaluator
		// from the proof key) advertises token_type "DPoP"; otherwise "Bearer".
		var tokenType = !string.IsNullOrEmpty(authContext.ProofKeyThumbprint)
			? TokenTypes.DPoP
			: TokenTypes.Bearer;

		return new TokenIssued(
			accessToken,
			tokenType,
			lifetime,
			TokenTypeIdentifiers.AccessToken)
		{
			// RFC 9396 section 7: read from the minted token, which location filtering may narrow below the context; cloned,
			// as the array belongs to that token's payload.
			AuthorizationDetails =
				accessToken.Token.Payload.Json[IanaClaimTypes.AuthorizationDetails] is JsonArray issued
					? (JsonArray)issued.DeepClone()
					: null,
		};
	}

	/// <summary>
	/// Spends the refresh token the response renews, if it renews one; false when another request has spent it.
	/// </summary>
	private Task<bool> TrySpendAsync(TokenIssued response, JsonWebToken? presentedRefreshToken, ClientInfo clientInfo)
	{
		if (response.RefreshToken is null || presentedRefreshToken is null)
			return Task.FromResult(true);

		return refreshTokenService.TrySpendAsync(presentedRefreshToken, clientInfo);
	}

	private async Task AddRefreshTokenAsync(
		TokenIssued response,
		ValidTokenRequest request,
		AuthorizationContext authContext,
		JsonWebToken? presentedRefreshToken,
		string? grantId)
	{
		var clientInfo = request.ClientInfo;

		var grantContext = request.AuthorizedGrant.Context;
		var refreshContext = clientInfo.ClientType switch
		{
			// A confidential client's refresh token is bound by its authentication, so a refresh may use another key (RFC
			// 9449 section 5) or another certificate, which RFC 8705 section 4 binds for a public client alone.
			ClientType.Confidential => grantContext with
			{
				ProofKeyThumbprint = null,
				CertificateSha256Thumbprint = null,
			},

			// A public client's refresh token is bound as its access token is: to the live proof's key (RFC 9449
			// section 5) and the certificate (RFC 8705 section 4), each null if absent.
			ClientType.Public => grantContext with
			{
				ProofKeyThumbprint = authContext.ProofKeyThumbprint,
				CertificateSha256Thumbprint = authContext.CertificateSha256Thumbprint,
			},

			_ => throw new ArgumentOutOfRangeException(
				nameof(request), clientInfo.ClientType, "A client type without a refresh-token binding rule."),
		};

		response.RefreshToken = await refreshTokenService.CreateRefreshTokenAsync(
			request.AuthorizedGrant.AuthSession,
			refreshContext,
			clientInfo,
			presentedRefreshToken,
			grantId.NotNull(nameof(grantId)));
	}

	/// <summary>
	/// Adds the ID token the <c>openid</c> scope calls for, or answers with the refusal of a client it cannot be
	/// encrypted to.
	/// </summary>
	private async Task<OidcError?> AddIdentityTokenAsync(
		TokenIssued response,
		ValidTokenRequest request,
		AuthorizationContext authContext)
	{
		// The bindings exist only when the caller says it IS the push path. The mode could be read
		// off clientInfo instead, and is not, so that this method does not have to know CIBA's
		// delivery rules to serve every other grant type - see PushDeliveryBindings.
		//
		// The refresh token is read from the RESPONSE because it was minted above. That order is
		// load-bearing: assembling these bindings before the branch that mints it silently drops
		// rt_hash from every push notification that carries one.
		var pushBindings = request.PushDeliveryOf is { } authenticationRequestId
			? new PushDeliveryBindings(authenticationRequestId, response.RefreshToken?.EncodedJwt)
			: null;

		try
		{
			response.IdToken = await identityTokenService.CreateIdentityTokenAsync(
				request.AuthorizedGrant.AuthSession,
				authContext,
				request.ClientInfo,
				false,
				null,
				response.AccessToken.EncodedJwt,
				pushBindings);
		}
		catch (ClientJwtRefusedException refused)
		{
			return refused.Refusal;
		}

		return null;
	}
}
