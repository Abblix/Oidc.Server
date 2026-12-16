// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Utils;

using static Abblix.Oidc.Server.Model.ClientRegistrationRequest;

namespace Abblix.Oidc.Server.Endpoints.DynamicClientManagement.Validation;

/// <summary>
/// Validates CIBA-related metadata (OpenID Connect Client-Initiated Backchannel Authentication 1.0, Section 4):
/// the consistency between <c>backchannel_token_delivery_mode</c> and
/// <c>backchannel_client_notification_endpoint</c>, and that
/// <c>backchannel_authentication_request_signing_alg</c> is on the server's supported list.
/// </summary>
/// <param name="jwtValidator">Source of supported JWT signing algorithms.</param>
public class BackChannelAuthenticationValidator(IJsonWebTokenValidator jwtValidator)
    : IClientRegistrationContextValidator
{
    /// <inheritdoc />
    public Task<OidcError?> ValidateAsync(TenantDefinition tenant, ClientRegistrationValidationContext context)
        => Task.FromResult(Validate(context));

    /// <summary>
    /// Applies the CIBA consistency rules: <c>poll</c> must not include a notification endpoint;
    /// <c>ping</c> and <c>push</c> must include one; the signing algorithm, when present, must
    /// be supported.
    /// </summary>
    private OidcError? Validate(ClientRegistrationValidationContext context)
    {
        switch (context.Request)
        {
            case {
                BackChannelTokenDeliveryMode: BackchannelTokenDeliveryModes.Poll,
                BackChannelClientNotificationEndpoint: not null,
            }:
                return new OidcError(
                    ErrorCodes.InvalidClientMetadata,
                    "Notification endpoint is invalid if the token delivery mode is set to poll");

            case {
                BackChannelTokenDeliveryMode:
                    BackchannelTokenDeliveryModes.Ping or
                    BackchannelTokenDeliveryModes.Push,
                BackChannelClientNotificationEndpoint: null,
            }:
                return new OidcError(
                    ErrorCodes.InvalidClientMetadata,
                    "Notification endpoint is required if the token delivery mode is set to ping or push");

            // "not null and" is load-bearing: null is also none of poll, ping or push, and a registration naming no mode
            // must not be told its mode is unsupported.
            case {
                BackChannelTokenDeliveryMode: not null and not (
                    BackchannelTokenDeliveryModes.Poll or
                    BackchannelTokenDeliveryModes.Ping or
                    BackchannelTokenDeliveryModes.Push),
            }:
                return new OidcError(
                    ErrorCodes.InvalidClientMetadata,
                    "The specified token delivery mode is not supported");
            // CIBA Core 1.0 sections 7.1 and 10.1 require client authentication, so naming a delivery mode is judged like
            // asking for the grant.
            case { BackChannelTokenDeliveryMode: not null }
                when ConfidentialGrantTypes.Refuses(context.Request.TokenEndpointAuthMethod, GrantTypes.Ciba):
                return new OidcError(
                    ErrorCodes.InvalidClientMetadata,
                    "A client using backchannel authentication must authenticate to the server");
        }

        // After the mode arms (mode errors first), before the null-mode exit. CIBA Core 1.0 section 4: HTTPS; absolute
        // first, as JSON ignores [AbsoluteUri] and Scheme throws on a relative URI.
        if (context.Request.BackChannelClientNotificationEndpoint
            is not (null or { IsAbsoluteUri: true, Scheme: "https" }))
        {
            return new OidcError(
                ErrorCodes.InvalidClientMetadata,
                $"The {Parameters.BackChannelClientNotificationEndpoint} must be an absolute URI using "
                + "the HTTPS scheme");
        }

        if (context.Request.BackChannelTokenDeliveryMode is null)
            return null;

        var signingAlgorithm = context.Request.BackChannelAuthenticationRequestSigningAlg;
        if (signingAlgorithm.HasValue() &&
            !jwtValidator.SigningAlgorithmsSupported.Contains(signingAlgorithm, StringComparer.Ordinal))
        {
            return new OidcError(
                ErrorCodes.InvalidClientMetadata,
                "The specified signing algorithm is not supported");
        }

        return null;
    }
}
