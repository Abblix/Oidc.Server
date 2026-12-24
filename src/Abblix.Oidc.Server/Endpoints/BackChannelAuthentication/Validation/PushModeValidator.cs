// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Utils;

namespace Abblix.Oidc.Server.Endpoints.BackChannelAuthentication.Validation;

/// <summary>
/// Validates required parameters for CIBA push mode authentication requests.
/// Ensures that clients using push mode have proper HTTPS endpoint configuration and provide the token
/// their tokens are delivered with.
/// </summary>
public class PushModeValidator : IBackChannelAuthenticationContextValidator
{
    /// <summary>
    /// Validates push mode specific requirements: client_notification_token must be present, and
    /// backchannel_client_notification_endpoint must be present and use HTTPS.
    /// </summary>
    /// <param name="tenant">The tenant the request is served at.</param>
    /// <param name="context">The validation context containing request and client information.</param>
    /// <returns>An error if validation fails, null if successful.</returns>
    public Task<OidcError?> ValidateAsync(TenantDefinition tenant, BackChannelAuthenticationValidationContext context)
    {
        if (context.ClientInfo.BackChannelTokenDeliveryMode != BackchannelTokenDeliveryModes.Push)
            return Task.FromResult<OidcError?>(null);

        // CIBA Core 1.0 section 7.1: "REQUIRED if the Client is registered to use Ping or Push modes"
        if (!context.Request.ClientNotificationToken.HasValue())
        {
            return Task.FromResult<OidcError?>(new OidcError(
                ErrorCodes.InvalidRequest,
                "The client_notification_token parameter is required for push mode"));
        }

        // The client has authenticated, so its registration is at fault: unauthorized_client (CIBA Core 1.0 section
        // 13), not invalid_client, whose 401 would challenge credentials that worked.
        if (context.ClientInfo.BackChannelClientNotificationEndpoint == null)
        {
            return Task.FromResult<OidcError?>(new OidcError(
                ErrorCodes.UnauthorizedClient,
                "The client is not configured with a backchannel_client_notification_endpoint"));
        }

        // CIBA Core 1.0 section 9 requires HTTPS and TLS; only the scheme is checkable here, TLS is the host's
        // transport.
        if (!string.Equals(
            context.ClientInfo.BackChannelClientNotificationEndpoint.Scheme,
            Uri.UriSchemeHttps,
            StringComparison.OrdinalIgnoreCase))
        {
            return Task.FromResult<OidcError?>(new OidcError(
                ErrorCodes.UnauthorizedClient,
                "The backchannel_client_notification_endpoint must use HTTPS for security"));
        }

        return Task.FromResult<OidcError?>(null);
    }
}
