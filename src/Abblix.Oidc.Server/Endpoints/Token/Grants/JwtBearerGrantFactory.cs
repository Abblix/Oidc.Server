// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.RandomGenerators;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Model;
using Abblix.Utils;

namespace Abblix.Oidc.Server.Endpoints.Token.Grants;

/// <summary>
/// Opens a new session for the subject the assertion names, under the name of its issuer.
/// </summary>
/// <param name="sessionIdGenerator">Names the session.</param>
/// <param name="timeProvider">Dates the session.</param>
public class JwtBearerGrantFactory(
	ISessionIdGenerator sessionIdGenerator,
	TimeProvider timeProvider) : IJwtBearerGrantFactory
{
	/// <inheritdoc />
	public Task<Result<AuthorizedGrant, OidcError>> CreateAsync(
		TenantDefinition tenant,
		JwtBearerValidationContext assertion,
		TokenRequest request,
		ClientInfo clientInfo,
		CancellationToken cancellationToken)
	{
		// A direct grant: the token request is the authorization, so its RFC 8707 resources, already validated, are
		// the audience.
		var context = new AuthorizationContext(clientInfo.ClientId, request.Scope, null, request.Resources);

		var authSession = new AuthSession(
			Subject: assertion.Subject,
			SessionId: sessionIdGenerator.GenerateSessionId(),
			AuthenticationTime: timeProvider.GetUtcNow(),
			IdentityProvider: assertion.Issuer);

		return Task.FromResult<Result<AuthorizedGrant, OidcError>>(new AuthorizedGrant(authSession, context));
	}
}
