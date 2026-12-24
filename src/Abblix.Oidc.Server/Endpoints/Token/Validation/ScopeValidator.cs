// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ScopeManagement;

namespace Abblix.Oidc.Server.Endpoints.Token.Validation;

/// <summary>
/// Validates the scopes specified in token requests using a scope manager to ensure their validity and availability.
/// This validator checks whether each requested scope is recognized and authorized for use, ensuring that clients
/// only receive permissions appropriate to their needs and in compliance with server policies.
/// </summary>
/// <remarks>
/// Judges a grant the request itself authorizes, before the grant is built: its grant holds the resources the request
/// names, so a scope only a resource declares is judged against those. A grant authorized earlier is judged once it
/// is known (<see cref="GrantedScopeValidator"/>); until then the context holds the scopes the server itself declares,
/// not yet judged, for a host's own validator to narrow.
/// </remarks>
/// <param name="scopeManager">The manager responsible for maintaining and validating scope definitions.</param>
public class ScopeValidator(IScopeManager scopeManager): SyncTokenContextValidatorBase
{
    /// <summary>
    /// Validates the scopes specified in the token request context. This method ensures that all requested scopes
    /// are recognized by the scope manager and are permissible for the requesting client.
    /// </summary>
    /// <param name="context">The context containing the token request information,
    /// including the scopes to be validated.</param>
    /// <returns>
    /// A <see cref="OidcError"/> if any of the requested scopes are invalid or not permitted,
    /// including an error code and a message describing the issue;
    /// otherwise, returns null indicating that all requested scopes are valid.
    /// </returns>
    protected override OidcError? Validate(TokenValidationContext context)
    {
        if (!GrantsAuthorizedEarlier.Include(context.Request.GrantType))
            return TokenRequestScope.Judge(scopeManager, context, context.Resources);

        context.Scope = TokenRequestScope.DeclaredByTheServer(scopeManager, context.Request);
        return null;
    }
}
