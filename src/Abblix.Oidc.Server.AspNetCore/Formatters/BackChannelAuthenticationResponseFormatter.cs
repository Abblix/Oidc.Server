// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Model;
using Abblix.Utils;
using Microsoft.AspNetCore.Http;
using Microsoft.Net.Http.Headers;

namespace Abblix.Oidc.Server.AspNetCore.Formatters;

/// <summary>
/// Handles the formatting of responses for back-channel authentication requests.
/// This class ensures that the appropriate HTTP responses are generated based on the type of back-channel
/// authentication response, encapsulating success or error scenarios as defined by OAuth 2.0 standards.
/// </summary>
/// <typeparam name="TResult">The transport's result type: an MVC action result or a Minimal API result.</typeparam>
/// <param name="results">Creates the results of the transport.</param>
/// <param name="tenantAccessor">Names the tenant the request is served at.</param>
internal sealed class BackChannelAuthenticationResponseFormatter<TResult>(
    IResultFactory<TResult> results,
    ITenantAccessor tenantAccessor)
    : IBackChannelAuthenticationResponseFormatter<TResult>
    where TResult : class
{
    /// <summary>
    /// This method transforms the back-channel authentication response into a suitable HTTP response,
    /// ensuring that different outcomes (success or various types of errors) are appropriately represented
    /// as HTTP status codes and payloads.
    /// </summary>
    /// <param name="request">The original back-channel authentication request that triggered the response.</param>
    /// <param name="clientRequest">The client request containing authentication details.</param>
    /// <param name="response">The back-channel authentication response result that needs to be formatted into an HTTP result.
    /// </param>
    /// <returns>A <see cref="Task"/> representing the asynchronous operation,
    /// with the formatted response as an <typeparamref name="TResult"/>.</returns>
    /// <remarks>
    /// This method formats successful authentication requests as <c>200 OK</c>,
    /// a device handler's refusal as <c>401 Unauthorized</c> or <c>403 Forbidden</c>,
    /// and every other error as the token endpoint formats it (<c>invalid_client</c> as 401, the rest as 400).
    /// Per RFC 9110 Section 11.6.1, all <c>401</c> responses include a <c>WWW-Authenticate</c> header
    /// matching the client's authentication scheme per RFC 6749 Section 5.2.
    /// </remarks>
    public Task<TResult> FormatResponseAsync(
        BackChannelAuthenticationRequest request,
        ClientRequest clientRequest,
        Result<BackChannelAuthenticationSuccess, OidcError> response)
    {
        return Task.FromResult(response.Match(
            onSuccess: success => results.Object(success),
            onFailure: error =>
            {
                return error switch
                {
                    BackChannelAuthenticationUnauthorized
                        => results.WithHeader(
                            results.Error(error, StatusCodes.Status401Unauthorized),
                            HeaderNames.WWWAuthenticate,
                            FormatClientChallenge(clientRequest)),

                    BackChannelAuthenticationForbidden
                        => results.Error(error, StatusCodes.Status403Forbidden),

                    // CIBA Core 1.0 section 13: invalid_client is HTTP 401 and the rest 400, even where no Basic challenge is
                    // owed, as no other client authentication method has an HTTP scheme.
                    { Error: ErrorCodes.InvalidClient }
                        => results.Format(error, StatusCodes.Status401Unauthorized, tenantAccessor.CurrentTenant().IssuerAsWritten()),

                    _ => results.Format(error, StatusCodes.Status400BadRequest, tenantAccessor.CurrentTenant().IssuerAsWritten()),
                };
            }));
    }

    /// <summary>
    /// Builds the <c>WWW-Authenticate</c> challenge matching the client's authentication scheme.
    /// Per RFC 6749 Section 5.2, the challenge scheme MUST match what the client attempted.
    /// Falls back to <c>Bearer</c> when the client did not use the <c>Authorization</c> header
    /// (e.g., <c>client_secret_post</c> or <c>private_key_jwt</c>).
    /// </summary>
    private string FormatClientChallenge(ClientRequest clientRequest)
    {
        var scheme = TokenTypes.Basic.Equals(clientRequest.AuthorizationHeader?.Scheme, StringComparison.OrdinalIgnoreCase)
            ? TokenTypes.Basic
            : TokenTypes.Bearer;

        return $"{scheme} realm=\"{tenantAccessor.CurrentTenant().IssuerAsWritten()}\"";
    }
}
