// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common.Exceptions;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Endpoints.Authorization.Interfaces;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Microsoft.AspNetCore.Http;
using Core = Abblix.Oidc.Server.Endpoints.PushedAuthorization.Interfaces;
using CoreModel = Abblix.Oidc.Server.Model;
using ParResponse = Abblix.Oidc.Server.Model.PushedAuthorizationResponse;

namespace Abblix.Oidc.Server.AspNetCore.Formatters;

/// <summary>
/// Implements response formatting for pushed authorization requests.
/// </summary>
/// <remarks>
/// PAR is a server-to-server endpoint per RFC 9126; responses are always JSON. Error responses
/// never redirect - that would land programmatic OAuth clients on a user-facing login page.
/// For the same reason this formatter does not delegate to the browser-flow redirect delivery in
/// <see cref="AuthorizationResponseFormatter{TResult}"/>, which is intended for the authorization endpoint.
/// </remarks>
/// <typeparam name="TResult">The transport's result type: an MVC action result or a Minimal API result.</typeparam>
/// <param name="results">Creates the results of the transport.</param>
/// <param name="tenantAccessor">Names the tenant the request is served at.</param>
internal sealed class PushedAuthorizationResponseFormatter<TResult>(IResultFactory<TResult> results, ITenantAccessor tenantAccessor)
    : IPushedAuthorizationResponseFormatter<TResult>
    where TResult : class
{
    /// <summary>
    /// Asynchronously formats the response to a pushed authorization request.
    /// </summary>
    /// <param name="request">The original authorization request.</param>
    /// <param name="response">The response from processing the authorization request.
    /// This could be a <see cref="Core.PushedAuthorizationResponse"/> indicating success,
    /// or an <see cref="AuthorizationError"/> indicating failure.</param>
    /// <returns>A task that resolves to a result suitable for returning from the endpoint,
    /// representing the formatted response. This could include setting specific HTTP status codes
    /// or returning error information.</returns>
    public Task<TResult> FormatResponseAsync(
        CoreModel.AuthorizationRequest request,
        AuthorizationResponse response)
    {
        TResult result = response switch
        {
            Core.PushedAuthorizationResponse par => results.Json(
                new ParResponse
                {
                    RequestUri = par.RequestUri,
                    ExpiresIn = par.ExpiresIn,
                },
                StatusCodes.Status201Created),

            // A refusal answered by its status, as a client whose metadata document could not be had for now is
            // (draft-ietf-oauth-client-id-metadata-document-03 section 6.1, experimental)
            AuthorizationError { Refusal: { } refusal } => results.Format(
                refusal,
                StatusCodes.Status400BadRequest,
                tenantAccessor.CurrentTenant().IssuerAsWritten()),

            // RFC 9126 section 2.3: errors take the token endpoint's format (RFC 6749 section 5.2), through its policy,
            // Basic challenge included.
            AuthorizationError error => results.Format(
                new OidcError(error.Error, error.ErrorDescription),
                StatusCodes.Status400BadRequest,
                tenantAccessor.CurrentTenant().IssuerAsWritten()),

            _ => throw new UnexpectedTypeException(nameof(response), response.GetType()),
        };

        return Task.FromResult(result);
    }
}
