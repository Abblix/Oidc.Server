// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;

namespace Abblix.Oidc.Server.Endpoints.Token.Validation;

/// <summary>
/// Holds a token request to narrowing its grant: a resource it names that the grant does not hold refuses it
/// (RFC 8707 section 2.2), rather than a token being issued without that resource, and so does a scope naming none
/// of the granted scopes.
/// </summary>
/// <remarks>
/// Read once the grant is authorized and before an authorization code is spent, so a client refused here corrects
/// the request and redeems the code. A device code or a backchannel request is spent while its grant is authorized,
/// so for those grants a resource refusal ends the flow; the scope their token requests name is ignored
/// (<see cref="TokenRequestScope"/>).
/// </remarks>
public class GrantNarrowingValidator : SyncTokenContextValidatorBase
{
    /// <inheritdoc />
    protected override OidcError? Validate(TokenValidationContext context)
    {
        var grant = context.AuthorizedGrant.Context;

        // Judged first, since only dropping such a resource helps a request also naming a scope only it declares
        if (context.Resources.Any(definition => grant.Resources?.Contains(definition.Resource) != true))
        {
            return new OidcError(
                ErrorCodes.InvalidTarget,
                "The requested resource is not among the resources granted by the resource owner.");
        }

        // A scope partly outside the grant is narrowed to the granted ones, which the response reports in its scope.
        // The grant holds the name of a scope's definition, which a host's scope manager may answer another name with
        if (TokenRequestScope.NamedIn(context.Request) is { Length: > 0 } named &&
            TokenRequestScope.Narrow(
                grant.Scope,
                [.. named, .. from definition in context.Scope select definition.Scope]).Length == 0)
        {
            return new OidcError(
                ErrorCodes.InvalidScope,
                "The requested scope exceeds the scope granted by the resource owner.");
        }

        return null;
    }
}
