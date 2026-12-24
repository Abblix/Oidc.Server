// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Utils;

namespace Abblix.Oidc.Server.Endpoints.BackChannelAuthentication.Validation;

/// <summary>
/// What the CIBA ping and push modes require alike, since both have the server call the client's notification endpoint
/// with the token the client sent.
/// </summary>
internal static class ClientNotificationRules
{
    /// <summary>
    /// Why the client cannot be notified of this request's outcome, or null when it can.
    /// </summary>
    /// <param name="context">The validation context containing request and client information.</param>
    /// <param name="deliveryMode">The token delivery mode the client is registered for.</param>
    public static OidcError? WhyRefused(BackChannelAuthenticationValidationContext context, string deliveryMode)
    {
        // CIBA Core 1.0 section 7.1: "REQUIRED if the Client is registered to use Ping or Push modes"
        if (!context.Request.ClientNotificationToken.HasValue())
        {
            return new OidcError(
                ErrorCodes.InvalidRequest,
                $"The client_notification_token parameter is required for {deliveryMode} mode");
        }

        // Both modes require backchannel_client_notification_endpoint to be registered. The client has authenticated,
        // so its registration is at fault: CIBA Core 1.0 section 13, unauthorized_client.
        if (context.ClientInfo.BackChannelClientNotificationEndpoint == null)
        {
            return new OidcError(
                ErrorCodes.UnauthorizedClient,
                "The client is not configured with a backchannel_client_notification_endpoint");
        }

        // CIBA Core 1.0 Section 9 states both rules in one sentence: "It MUST be an HTTPS URL and
        // Communication with the Client Notification Endpoint MUST utilize TLS." Only the first is a
        // property of the registered value and checkable here; the second is the transport the host
        // establishes when it calls the endpoint. Section 10.3.1 is about what is delivered and says
        // nothing about the scheme.
        if (!string.Equals(
            context.ClientInfo.BackChannelClientNotificationEndpoint.Scheme,
            Uri.UriSchemeHttps,
            StringComparison.OrdinalIgnoreCase))
        {
            return new OidcError(
                ErrorCodes.UnauthorizedClient,
                "The backchannel_client_notification_endpoint must use HTTPS for security");
        }

        return null;
    }
}
