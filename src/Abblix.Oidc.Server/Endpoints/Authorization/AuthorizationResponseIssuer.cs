// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Authorization.Interfaces;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.Storages;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Features.UserInfo;
using Abblix.Oidc.Server.Model;
using Abblix.Utils;
using AuthorizationResponse = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse;

namespace Abblix.Oidc.Server.Endpoints.Authorization;

/// <summary>
/// Issues what an authorization request, already allowed, asks for.
/// </summary>
internal sealed class AuthorizationResponseIssuer(
	ISessionClientRegistry sessionClients,
	TimeProvider clock,
	IEnumerable<IAuthorizationResponseBuilder> responseProcessors,
	IUserInfoProvider? userInfoProvider)
{
	private readonly KnownUserCheck _knownUserCheck = new(userInfoProvider);

	// The ID token hashes the code and access token (OpenID Connect Core 1.0 sections 3.3.2.11 and 3.2.2.10), so
	// it is built last, whatever order the host enabled the flows in.
	private readonly IAuthorizationResponseBuilder[] _responseBuilders =
	[
		..responseProcessors.OrderBy(builder => builder.ResponseType == ResponseTypes.IdToken),
	];

	/// <summary>
	/// Records the client for the session and issues what each requested response type asks for, or refuses when a
	/// token is asked for and the host says the end user may no longer be issued one.
	/// </summary>
	public async Task<AuthorizationResponse> IssueAsync(
		TenantDefinition tenant,
		ValidAuthorizationRequest request,
		AuthSession authSession,
		AuthorizationContext authContext,
		string[]? responseType)
	{
		// A code is judged when it is redeemed; a token in the response itself has no later step to be refused at.
		if ((responseType.HasFlag(ResponseTypes.Token) || responseType.HasFlag(ResponseTypes.IdToken)) &&
		    await _knownUserCheck.IsRefusedAsync(tenant, authSession, grantType: null))
		{
			return new AuthorizationError(
				request.Model,
				ErrorCodes.AccessDenied,
				"Tokens are no longer issued for the end user.",
				request.ResponseMode,
				request.Model.RedirectUri);
		}

		// Recorded before anything is issued, so a store that refuses the record fails the authorization
		// rather than following a code or a token already handed out.
		await sessionClients.AddClientAsync(tenant, authSession.SessionId, request.ClientInfo.ClientId);

		// GrantedScopes is the consent-narrowed set, so the encoder advertises what was granted (RFC 6749 section 3.3).
		var result = new SuccessfullyAuthenticated(
			request.Model,
			request.ResponseMode,
			authSession.SessionId,
			[..await sessionClients.GetClientsAsync(tenant, authSession.SessionId)])
		{
			GrantedScopes = authContext.Scope,
			SessionPersistence = authSession.Persistence,
			Subject = authSession.Subject,
		};

		var authorizedGrant = new AuthorizedGrant(authSession, authContext) { AuthorizedAt = clock.GetUtcNow() };

		// A part with no registered builder never gets here: FlowTypeValidator rejected it with
		// unsupported_response_type.
		foreach (var builder in _responseBuilders)
		{
			if (!responseType.HasFlag(builder.ResponseType))
				continue;

			if (await builder.BuildResponseAsync(tenant, request, authorizedGrant, result) is { } refusal)
				return refusal;
		}

		return result;
	}
}
