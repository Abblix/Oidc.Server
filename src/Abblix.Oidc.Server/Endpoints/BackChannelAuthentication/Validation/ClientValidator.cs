// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ClientAuthentication;
using Abblix.Oidc.Server.Features.RequestObject;

namespace Abblix.Oidc.Server.Endpoints.BackChannelAuthentication.Validation;

/// <summary>
/// Validates the client in a backchannel authentication request, ensuring the client is registered
/// and authorized to perform the request as part of the authentication validation process.
/// </summary>
/// <param name="clientAuthenticator">The service used to authenticate and retrieve client information.</param>
public class ClientValidator(IClientAuthenticator clientAuthenticator) : IBackChannelAuthenticationContextValidator
{
    /// <summary>
    /// Validates the client in the context of a backchannel authentication request.
    /// Ensures that the client is recognized and authorized to make the request.
    /// </summary>
    /// <param name="context">
    /// The validation context containing the backchannel authentication request and client information.
    /// </param>
    /// <returns>
    /// A <see cref="OidcError"/> if the client is not valid,
    /// or null if the client is authorized.
    /// </returns>
    public async Task<OidcError?> ValidateAsync(
        BackChannelAuthenticationValidationContext context)
    {
        // The handler has authenticated the client already, and a client assertion can be presented only once
        if (context.ClientRequest.AuthenticatedClient is not { } clientInfo)
        {
            var authenticated = await BackChannelAuthenticationHandler.AuthenticateAsync(
                clientAuthenticator, context.ClientRequest);
            if (authenticated.TryGetFailure(out var refusal))
                return refusal;

            clientInfo = authenticated.GetSuccess();
        }

        if (context.Request.RequestObjectIssuer is { } issuer &&
            RequestObjectFetcher.IssuedByAnotherClient(clientInfo, issuer) is { } mismatch)
        {
            return new OidcError(ErrorCodes.InvalidRequest, mismatch.ErrorDescription);
        }

        context.ClientInfo = clientInfo;
        return null;
    }
}
