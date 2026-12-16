// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Token.Grants;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.PairwiseIdentifiers;

namespace Abblix.Oidc.Server.Endpoints.Token.Validation;

/// <summary>
/// Validates the authorization grant in the context of a token request, ensuring that the client may use the grant
/// type and that the grant's handler authorizes the request
/// </summary>
/// <remarks>
/// This validator interacts with the <see cref="IAuthorizationGrantHandler"/> to perform the necessary checks
/// on the authorization grant. The checks a grant type owns, such as the redirect URI of the authorization code
/// grant, live in its handler; the sector of a pairwise client is judged here by <c>PairwiseSectors</c>,
/// whichever handler authorizes the grant. If the grant is valid and authorized, it updates the validation context
/// </remarks>
/// <param name="grantHandler">The handler responsible for authorizing the grant.</param>
public class AuthorizationGrantValidator(IAuthorizationGrantHandler grantHandler): ITokenContextValidator
{
    /// <summary>
    /// Asynchronously validates the authorization grant in the token request context. This method checks if the grant
    /// is valid and authorized for the client making the request.
    /// </summary>
    /// <param name="tenant">The tenant the request is served at.</param>
    /// <param name="context">The validation context containing the token request and client information.</param>
    /// <returns>
    /// A <see cref="OidcError"/> if the authorization grant is invalid,
    /// including an error code and description;
    /// otherwise, null indicating that the grant is valid and the context has been updated.
    /// </returns>
    /// <param name="cancellationToken">Abandons the operation when the caller stops waiting.</param>
    public async Task<OidcError?> ValidateAsync(TenantDefinition tenant, TokenValidationContext context, CancellationToken cancellationToken)
    {
        // draft-ietf-oauth-v2-1-17 section 3.2.4: a type no handler serves is unsupported_grant_type, answered
        // before asking whether the client may use it.
        if (!grantHandler.GrantTypesSupported.Contains(context.Request.GrantType, StringComparer.Ordinal))
        {
            return new OidcError(
                ErrorCodes.UnsupportedGrantType,
                "The grant type is not supported");
        }

        if (!context.ClientInfo.MayUseGrantType(context.Request.GrantType))
        {
            return new OidcError(
                ErrorCodes.UnauthorizedClient,
                "The grant type is not allowed for this client");
        }

        // RFC 6749 section 4.4.2: a client authenticating with none is refused, since one from the host's own store
        // never passed the registration checks.
        if (ConfidentialGrantTypes.RefusedTo(context.ClientInfo.TokenEndpointAuthMethod, [context.Request.GrantType])
            is { Length: > 0 })
        {
            return new OidcError(
                ErrorCodes.UnauthorizedClient,
                "The grant type is only for a client that authenticates itself");
        }

        // A pairwise client is given an end user's identifier only through a URI or a key within its sector
        if (!PairwiseSectors.Admits(context.ClientInfo, context.Request.GrantType))
        {
            return new OidcError(
                ErrorCodes.UnauthorizedClient,
                "The grant type is not allowed for this client, whose sector is not proven for it");
        }

        // A grant starting from the client alone builds its context from the request's scope, so it is handed the
        // request with the scope it is served with
        var result = await grantHandler.AuthorizeAsync(
            tenant,
            context.Request with { Scope = TokenRequestScope.ServedFor(context) ?? [] },
            context.ClientInfo,
            context.Clients,
            cancellationToken);

        if (result.TryGetFailure(out var error))
        {
            return error;
        }

        var grant = result.GetSuccess();

        // The identifier a code names is sealed for the client at redemption, so a code delivered to a URI the client no
        // longer holds is not redeemed
        if (context.Request.GrantType == GrantTypes.AuthorizationCode &&
            !PairwiseSectors.AdmitsCodeDeliveredTo(context.ClientInfo, grant.Context.RedirectUri))
        {
            return new OidcError(ErrorCodes.InvalidGrant, "The authorization code was not delivered to a redirect URI of this client");
        }

        context.AuthorizedGrant = grant;
        return null;
    }
}
