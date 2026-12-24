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
using Abblix.Oidc.Server.Features.PairwiseIdentifiers;

namespace Abblix.Oidc.Server.Endpoints.DeviceAuthorization.Validation;

/// <summary>
/// Validates the client in a device authorization request.
/// </summary>
/// <param name="clientAuthenticator">The service used to authenticate clients.</param>
public class ClientValidator(IClientAuthenticator clientAuthenticator) : IDeviceAuthorizationContextValidator
{
    /// <inheritdoc />
    public async Task<OidcError?> ValidateAsync(DeviceAuthorizationValidationContext context)
    {
        var clientInfo = await clientAuthenticator.TryAuthenticateClientAsync(context.ClientRequest);
        if (clientInfo == null)
        {
            // RFC 8628 section 3.2 answers an error the way the token endpoint does, and RFC 6749 section 5.2 names
            // a failed client authentication invalid_client.
            return new OidcError(
                ErrorCodes.InvalidClient,
                "The client is not authorized");
        }

        if (!clientInfo.EffectiveGrantTypes.Contains(GrantTypes.DeviceAuthorization))
        {
            return new OidcError(
                ErrorCodes.UnauthorizedClient,
                "The client is not authorized to use the device authorization grant");
        }

        // Before any code is issued to a user who would approve it
        if (!PairwiseSectors.Admits(clientInfo, GrantTypes.DeviceAuthorization))
        {
            return new OidcError(
                ErrorCodes.UnauthorizedClient,
                "The client is not authorized to use the device authorization grant, as its sector is not proven for it");
        }

        context.ClientInfo = clientInfo;
        return null;
    }
}
