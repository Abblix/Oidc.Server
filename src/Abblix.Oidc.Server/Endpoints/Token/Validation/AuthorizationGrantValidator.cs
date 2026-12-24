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
using Abblix.Oidc.Server.Features.PairwiseIdentifiers;
using Abblix.Oidc.Server.Features.UriValidation;

namespace Abblix.Oidc.Server.Endpoints.Token.Validation;

/// <summary>
/// Validates the authorization grant in the context of a token request, ensuring that the request is authorized
/// and that a grant obtained at a redirect URI is redeemed with that URI.
/// </summary>
/// <remarks>
/// This validator interacts with the <see cref="IAuthorizationGrantHandler"/> to perform the necessary checks
/// on the authorization grant. It ensures that the token request is made for an authorized grant and verifies
/// the redirect URI of a grant that has one. If the grant is valid and authorized, it updates the validation context.
/// </remarks>
/// <param name="grantHandler">The handler responsible for authorizing the grant.</param>
public class AuthorizationGrantValidator(IAuthorizationGrantHandler grantHandler): ITokenContextValidator
{
    /// <summary>
    /// Asynchronously validates the authorization grant in the token request context. This method checks if the grant
    /// is valid and authorized for the client making the request. It also ensures that an authorization code is redeemed
    /// with the redirect URI of its authorization request, whichever handler of that grant the host registers.
    /// </summary>
    /// <param name="context">The validation context containing the token request and client information.</param>
    /// <returns>
    /// A <see cref="OidcError"/> if the authorization grant is invalid,
    /// including an error code and description;
    /// otherwise, null indicating that the grant is valid and the context has been updated.
    /// </returns>
    /// <param name="cancellationToken">Abandons the operation when the caller stops waiting.</param>
    public async Task<OidcError?> ValidateAsync(TokenValidationContext context, CancellationToken cancellationToken)
    {
        // Ensure the client is authorized to use the requested grant type
        if (!context.ClientInfo.EffectiveGrantTypes.Contains(context.Request.GrantType))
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

        var result = await grantHandler.AuthorizeAsync(context.Request, context.ClientInfo, cancellationToken);

        if (result.TryGetFailure(out var error))
        {
            return error;
        }

        var grant = result.GetSuccess();

        // RFC 6749 section 4.1.3: a code is redeemed only with the "identical" redirect_uri of its request. Any
        // other grant without one ignores the parameter, as section 3.2 has the server ignore unrecognized parameters.
        if ((context.Request.GrantType == GrantTypes.AuthorizationCode || grant.Context.RedirectUri is not null) &&
            !RedirectUriComparison.AreIdentical(grant.Context.RedirectUri, context.Request.RedirectUri))
        {
            return new OidcError(
                ErrorCodes.InvalidGrant,
                "The redirect Uri value does not match to the value used before");
        }

        // The identifier a code names is sealed for the client at redemption, so the code is redeemed only when it was
        // delivered to a redirect URI the client holds
        if (context.Request.GrantType == GrantTypes.AuthorizationCode &&
            !PairwiseSectors.AdmitsCodeDeliveredTo(context.ClientInfo, grant.Context.RedirectUri))
        {
            return new OidcError(ErrorCodes.InvalidGrant, "The authorization code was not delivered to a redirect URI of this client");
        }

        // Accept the request if the grant is valid, and securely store it in the validation context
        // for further processing
        context.AuthorizedGrant = grant;
        return null;
    }
}
