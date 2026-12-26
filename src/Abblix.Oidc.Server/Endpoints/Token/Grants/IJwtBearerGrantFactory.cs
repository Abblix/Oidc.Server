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
using Abblix.Oidc.Server.Features.UserInfo;
using Abblix.Oidc.Server.Model;
using Abblix.Utils;

namespace Abblix.Oidc.Server.Endpoints.Token.Grants;

/// <summary>
/// Creates the grant a validated JWT Bearer assertion (RFC 7523) authorizes. A host registers its own to decide what
/// session an assertion opens, for example one of its own user in place of the subject the assertion names.
/// </summary>
/// <remarks>
/// The assertion has passed every check by the time it gets here, and is still accepted only once whatever is returned.
/// <para>
/// A grant whose session keeps the assertion's subject and issuer rests on the word of that issuer, and
/// <see cref="IUserInfoProvider"/> is not asked whether tokens may be issued for it. A session with another subject or
/// identity provider belongs to a user of the host, who is asked about like any other.
/// </para>
/// </remarks>
public interface IJwtBearerGrantFactory
{
	/// <summary>
	/// Creates the grant of the client that presented the assertion, or refuses it.
	/// </summary>
	/// <param name="tenant">The tenant the assertion was presented at.</param>
	/// <param name="assertion">The validated assertion.</param>
	/// <param name="request">The token request, whose scopes and resources are already validated.</param>
	/// <param name="clientInfo">The client that presented the assertion.</param>
	/// <param name="cancellationToken">Abandons the operation when the caller stops waiting.</param>
	/// <returns>The grant, whose session has an identifier of its own, or the error the client is answered with, such as
	/// <c>invalid_grant</c> for a subject the host has no user for.</returns>
	Task<Result<AuthorizedGrant, OidcError>> CreateAsync(
		TenantDefinition tenant,
		JwtBearerValidationContext assertion,
		TokenRequest request,
		ClientInfo clientInfo,
		CancellationToken cancellationToken);
}
