// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Authorization.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.ReusePrevention;
using Abblix.Utils;
using static Abblix.Oidc.Server.Model.AuthorizationRequest;

namespace Abblix.Oidc.Server.Endpoints.Authorization.Validation;

/// <summary>
/// Implements nonce validation for authorization requests in compliance with OAuth 2.0 and OpenID Connect specifications.
/// This validator ensures the presence of a nonce parameter when the response type includes an ID token, as by
/// OpenID Connect Core 1.0 specification. It extends <see cref="SyncAuthorizationContextValidatorBase"/> for
/// synchronous validation.
/// Refer to RFC 6749 and OpenID Connect Core 1.0 for more details on authorization request parameters.
/// </summary>
public class NonceValidator(IAuthorizationValueReuseDetector reuseDetector) : IAuthorizationContextValidator
{
    /// <summary>
    /// Validates the nonce in the authorization request as per OpenID Connect Core 1.0 specifications.
    /// </summary>
    /// <param name="tenant">The tenant the request is served at.</param>
    /// <param name="context">The <see cref="AuthorizationValidationContext"/> containing the authorization request
    /// to be validated.</param>
    /// <returns>
    /// An <see cref="AuthorizationRequestValidationError"/> if the validation fails due to a missing nonce
    /// when the response type includes an ID token, as by OpenID Connect Core 1.0;
    /// otherwise, null indicating successful validation.
    /// </returns>
    public async Task<AuthorizationRequestValidationError?> ValidateAsync(TenantDefinition tenant, AuthorizationValidationContext context)
    {
        var request = context.Request;
        var responseType = request.ResponseType.NotNull(nameof(request.ResponseType));

        // Nonce is required only when an id_token returns from this endpoint (OpenID Connect Core 1.0 sections 3.2.2.1
        // and 3.3.2.11); "code token" leaves it optional, which OIDF certification depends on.
        if (responseType.Contains(ResponseTypes.IdToken) && string.IsNullOrEmpty(request.Nonce))
        {
            return context.InvalidRequest(
                $"Nonce is required for the requested {Parameters.ResponseType}, as specified in OpenID Connect Core 1.0.");
        }

        // FAPI 1.0 Part 1 section 5.2.2.2: nonce is required when the client names the openid scope, not when it is a
        // default.
        if (string.IsNullOrEmpty(request.Nonce) &&
            SecurityProfileRequirements.For(context.ClientInfo, tenant.DefaultSecurityProfile).RequireNonceWithOpenIdScope &&
            context.ClientRequestsOpenId())
        {
            return context.InvalidRequest("The security profile requires a nonce with the openid scope");
        }

        // A nonce must be transaction-specific (RFC 9700 section 2.1.1). When reuse detection is on, reject a
        // value this client already used for a previously issued authorization code.
        if (request.Nonce is { } nonce && !string.IsNullOrEmpty(nonce) &&
            await reuseDetector.IsReusedAsync(tenant, context.ClientInfo.ClientId, Parameters.Nonce, nonce))
        {
            return context.InvalidRequest("The nonce must be unique per authorization request");
        }

        return null;
    }
}
