// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.Tokens.Validation;
using Abblix.Utils;

namespace Abblix.Oidc.Server.Endpoints.BackChannelAuthentication.Validation;

/// <summary>
/// Validates the user's identity in a backchannel authentication request, ensuring that valid identity hints
/// (e.g., login hints, tokens) are provided and correctly processed.
/// </summary>
/// <param name="hintParser">Decides whether an <c>id_token_hint</c> is an ID token this server issued.</param>
/// <param name="clientJwtValidator">Validator for JWTs issued by clients.</param>
/// <param name="clientInfoProvider">Finds a client a login hint token names other than the requesting one.</param>
public class UserIdentityValidator(
    IIdTokenHintParser hintParser,
    IClientJwtValidator clientJwtValidator,
    IClientInfoProvider clientInfoProvider): IBackChannelAuthenticationContextValidator
{
    /// <summary>
    /// Validates the user's identity based on the provided identity hints, such as login hint, login hint token,
    /// or ID token hint. It ensures that only one identity hint is present and attempts to process the hint
    /// to confirm the user's identity.
    /// </summary>
    /// <param name="tenant">The tenant the request is served at.</param>
    /// <param name="context">Contains the backchannel authentication request and client information.</param>
    /// <returns>
    /// Returns a <see cref="OidcError"/> if the identity validation fails,
    /// or null if the identity is successfully validated.
    /// </returns>
    public async Task<OidcError?> ValidateAsync(
        TenantDefinition tenant,
        BackChannelAuthenticationValidationContext context)
    {
        var request = context.Request;

        var userIdentityCount = new[]
            {
                request.LoginHint,
                request.LoginHintToken,
                request.IdTokenHint
            }
            .Count(id => id.HasValue());

        switch (userIdentityCount)
        {
            case 1:
                break;

            case 0:
                return new OidcError(
                    ErrorCodes.InvalidRequest, "The user's identity is unknown.");

            default:
                return new OidcError(
                    ErrorCodes.InvalidRequest,
                    "User identity is not determined due to conflicting hints.");
        }

        if (request.LoginHintToken.HasValue() && context.ClientInfo.ParseLoginHintTokenAsJwt)
        {
            // CIBA Core 1.0 section 7.1 leaves the login_hint_token format to the deployment, so the type is judged below
            // (RFC 8725 section 3.11).
            var loginHintTokenResult = await clientJwtValidator.ValidateAsync(
                tenant,
                context.ClientInfo,
                clientInfoProvider,
                request.LoginHintToken,
                TokenTypePolicy.CheckedByCaller,
                signingAlgorithms: null);

            if (loginHintTokenResult.TryGetSuccess(out var validJwt))
            {
                if (!JwtTypes.IsPermitted(validJwt.Token.Header.Type))
                {
                    return new OidcError(
                        ErrorCodes.InvalidRequest,
                        $"A token of type '{validJwt.Token.Header.Type}' cannot be used as a login_hint_token.");
                }

                if (validJwt.Client.ClientId != context.ClientInfo.ClientId)
                {
                    return new OidcError(
                        ErrorCodes.InvalidRequest,
                        "LoginHintToken issued by another client.");
                }

                context.LoginHintToken = validJwt.Token;
            }
            else
            {
                // The client opted into JWT parsing, so a failure is rejected rather than treated as no usable hint.
                return new OidcError(
                    ErrorCodes.InvalidRequest,
                    "LoginHintToken validation failed.");
            }
        }

        if (request.IdTokenHint.HasValue())
        {
            var idTokenResult = await ValidateIdTokenHint(tenant, context, request.IdTokenHint);
            if (idTokenResult.TryGetFailure(out var error))
            {
                return new OidcError(error.Error, error.ErrorDescription);
            }

            context.IdToken = idTokenResult.GetSuccess();
        }

        return null;
    }

    /// <summary>
    /// Validates the ID token hint to ensure it is properly issued and valid.
    /// </summary>
    /// <param name="tenant">The tenant the request is served at.</param>
    /// <param name="context">The validation context containing the client information.</param>
    /// <param name="idTokenHint">The ID token hint string to be validated.</param>
    /// <returns>
    /// An <see cref="Result{JsonWebToken, AuthError}"/> representing the validation result,
    /// which can either be a successful token or an error.
    /// </returns>
    private async Task<Result<JsonWebToken, OidcError>> ValidateIdTokenHint(
        TenantDefinition tenant,
        BackChannelAuthenticationValidationContext context,
        string idTokenHint)
    {
        // The endpoints accepting the hint disagree about its audience; here OpenID Connect Core 1.0 section 2 requires
        // the requesting client.
        var result = await hintParser.ParseAsync(tenant, context.ClientInfo, idTokenHint);
        if (result.TryGetFailure(out var reason))
            return new OidcError(ErrorCodes.InvalidRequest, reason);

        var token = result.GetSuccess();

        var audiences = token.Payload.Audiences;
        if (!audiences.Contains(context.ClientInfo.ClientId, StringComparer.Ordinal))
        {
            return new OidcError(
                ErrorCodes.InvalidRequest,
                "The id token hint contains token issued for the client other than specified");
        }

        // A JARM response JWT passes everything above with no sub, and would start an authentication bound to nobody,
        // accepting whoever the host reached (CIBA Core 1.0 section 13).
        if (token.Payload.Subject is not { Length: > 0 })
        {
            return new OidcError(ErrorCodes.UnknownUserId, "The id token hint names no subject");
        }

        return token;
    }
}
