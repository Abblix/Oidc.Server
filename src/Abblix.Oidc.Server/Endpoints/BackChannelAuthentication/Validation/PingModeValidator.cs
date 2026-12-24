// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;

namespace Abblix.Oidc.Server.Endpoints.BackChannelAuthentication.Validation;

/// <summary>
/// Validates required parameters for CIBA ping mode authentication requests.
/// Ensures that clients using ping mode have proper configuration and provide necessary tokens.
/// </summary>
public class PingModeValidator : IBackChannelAuthenticationContextValidator
{
    /// <summary>
    /// Validates ping mode specific requirements: client_notification_token and
    /// backchannel_client_notification_endpoint must be present.
    /// </summary>
    /// <param name="context">The validation context containing request and client information.</param>
    /// <returns>An error if validation fails, null if successful.</returns>
    public Task<OidcError?> ValidateAsync(BackChannelAuthenticationValidationContext context)
    {
        // Only validate if client is configured for ping mode
        if (context.ClientInfo.BackChannelTokenDeliveryMode != BackchannelTokenDeliveryModes.Ping)
            return Task.FromResult<OidcError?>(null);

        return Task.FromResult(ClientNotificationRules.WhyRefused(context, BackchannelTokenDeliveryModes.Ping));
    }
}
