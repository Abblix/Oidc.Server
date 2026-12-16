// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.Mvc.ActionResults;
using Abblix.Oidc.Server.AspNetCore.Formatters;
using Abblix.Utils;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using TokenResponse = Abblix.Oidc.Server.Model.TokenResponse;

namespace Abblix.Oidc.Server.Mvc.Formatters;

/// <summary>
/// Formatter for token responses.
/// </summary>
/// <param name="tenantAccessor">Names the tenant the request is served at.</param>
public class TokenResponseFormatter(ITenantAccessor tenantAccessor) : ITokenResponseFormatter<ActionResult>
{
    /// <summary>
    /// Asynchronously formats the response for a token request.
    /// </summary>
    /// <param name="request">The token request.</param>
    /// <param name="response">The response from the token endpoint.</param>
    /// <returns>
    /// A task that returns the formatted token response.
    /// </returns>
    public Task<ActionResult> FormatResponseAsync(
        TokenRequest request,
        Result<TokenIssued, OidcError> response)
    {
        return Task.FromResult(response.Match(
            onSuccess: success =>
            {
                var tokenResponse = new TokenResponse
                {
                    AccessToken = success.AccessToken.EncodedJwt,
                    TokenType = success.TokenType,
                    IssuedTokenType = success.IssuedTokenType,
                    ExpiresIn = success.ExpiresIn,

                    RefreshToken = success.RefreshToken?.EncodedJwt,
                    Scope = success.Scope.ToArray() is { Length: > 0 } scope ? scope : null,
                    IdToken = success.IdToken?.EncodedJwt,
                    AuthorizationDetails = success.AuthorizationDetails,
                };

                return (ActionResult)new OkObjectResult(tokenResponse);
            },
            onFailure: FormatError));
    }

    private ActionResult FormatError(OidcError error)
    {
        // The shared formatter owns the status-code policy: invalid_client comes back as a 401 with a Basic challenge
        // where one is owed (OAuth 2.1 section 3.2.4), everything else as 400 with the JSON envelope.
        var result = error.Format(StatusCodes.Status400BadRequest, tenantAccessor.CurrentTenant().IssuerAsWritten());

        // RFC 9449 section 8: use_dpop_nonce MUST carry the nonce in a DPoP-Nonce header; the no-store of section 8.2
        // comes from the controller's ResponseCache.
        if (error is UseDPoPNonceError { Nonce: var nonce })
            result = result.WithHeader(HttpRequestHeaders.DPoPNonce, nonce);

        return result;
    }
}
