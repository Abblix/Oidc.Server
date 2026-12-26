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
using Abblix.Oidc.Server.Features.JwtBearer;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Model;
using Abblix.Utils;

namespace Abblix.Oidc.Server.Endpoints.Token.Grants;

/// <summary>
/// Adds to the grant a factory created what is the server's to decide, whatever the factory returned: the record its
/// assertion is spent with, and whether the host or the assertion's issuer answers for its user.
/// </summary>
/// <param name="factory">Creates the grant.</param>
/// <param name="assertedSessions">Remembers the session opened for an assertion's subject, so a refresh or an exchange
/// of its tokens is told from a sign-in the host performed. With none, the host is asked about the subject there.</param>
public sealed class GuardedJwtBearerGrantFactory(
	IJwtBearerGrantFactory factory,
	IAssertedSessionRegistry? assertedSessions = null) : IJwtBearerGrantFactory
{
	/// <inheritdoc />
	public async Task<Result<AuthorizedGrant, OidcError>> CreateAsync(
		TenantDefinition tenant,
		JwtBearerValidationContext assertion,
		TokenRequest request,
		ClientInfo clientInfo,
		CancellationToken cancellationToken)
	{
		var created = await factory.CreateAsync(tenant, assertion, request, clientInfo, cancellationToken);
		if (!created.TryGetSuccess(out var grant))
			return created;

		var session = grant.AuthSession;
		var namesHostUser = session.Subject != assertion.Subject || session.IdentityProvider != assertion.Issuer;
		if (!namesHostUser && assertedSessions is not null)
			await assertedSessions.RecordAsync(tenant, session.SessionId, clientInfo);

		return grant with { Redemption = assertion.SingleUse, NamesHostUser = namesHostUser };
	}
}
