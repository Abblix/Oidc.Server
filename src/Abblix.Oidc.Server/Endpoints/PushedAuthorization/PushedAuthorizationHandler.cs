// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Endpoints.Authorization.Interfaces;
using Abblix.Oidc.Server.Endpoints.Authorization.RequestFetching;
using Abblix.Oidc.Server.Endpoints.Authorization.Validation;
using Abblix.Oidc.Server.Endpoints.PushedAuthorization.Interfaces;
using Abblix.Oidc.Server.Features.ClientAuthentication;

namespace Abblix.Oidc.Server.Endpoints.PushedAuthorization;

/// <summary>
/// Handles the processing of Pushed Authorization Requests (PAR) by validating the requests and then processing
/// them if valid. This class acts as an intermediary between the validation and processing stages of the PAR workflow.
/// </summary>
/// <param name="fetcher">
/// An instance of <see cref="IAuthorizationRequestFetcher"/> used to resolve <c>request</c> /
/// <c>request_uri</c> JAR payloads before validation.</param>
/// <param name="validator">An instance of <see cref="IPushedAuthorizationRequestValidator"/> used for validating
/// pushed authorization requests.</param>
/// <param name="processor">An instance of <see cref="IPushedAuthorizationRequestProcessor"/> used for processing
/// validated authorization requests.</param>
/// <param name="clientAuthenticator">Authenticates the client before anything it sent is read. Without it the
/// validation authenticates the client, after the request object is read.</param>
public class PushedAuthorizationHandler(
    IAuthorizationRequestFetcher fetcher,
    IPushedAuthorizationRequestValidator validator,
    IPushedAuthorizationRequestProcessor processor,
    IClientAuthenticator? clientAuthenticator = null) : IPushedAuthorizationHandler
{
    /// <summary>
    /// Asynchronously handles a pushed authorization request by first validating it and then processing it if
    /// the validation is successful.
    /// </summary>
    /// <param name="authorizationRequest">The authorization request details as received from the client.</param>
    /// <param name="clientRequest">Additional client request information that may be needed for contextual validation.
    /// </param>
    /// <returns>
    /// A <see cref="Task"/> that upon completion yields an <see cref="AuthorizationResponse"/>, which could be a
    /// successful response with the request being processed or an error response if the validation fails.
    /// </returns>
    /// <remarks>
    /// This method ensures that pushed authorization requests are thoroughly validated against the system's
    /// criteria before proceeding with processing. This validation includes, but is not limited to, verifying
    /// the client's identity, the request's integrity, and its compliance with the system's policies.
    /// Successful validation leads to the processing of the request, which typically involves generating a request URI
    /// or an error response in case of failure.
    /// </remarks>
    public async Task<AuthorizationResponse> HandleAsync(
        Model.AuthorizationRequest authorizationRequest,
        Model.ClientRequest clientRequest)
    {
        // RFC 9126 section 2.1: authenticate before reading the object, so nothing is decrypted for an unauthenticated
        // caller
        if (clientAuthenticator is not null)
        {
            var clientInfo = await clientAuthenticator.TryAuthenticateClientAsync(clientRequest);
            if (clientInfo is null)
            {
                return new AuthorizationError(
                    authorizationRequest, ErrorFactory.InvalidClient("The client is not authorized"));
            }

            // The object is read for the client the request names, which has to be the one that authenticated
            if (authorizationRequest.ClientId is { } named && named != clientInfo.ClientId)
            {
                return new AuthorizationError(
                    authorizationRequest,
                    ErrorFactory.InvalidRequest(
                        "The pushed authorization request must be bound to the client that posted it"));
            }

            clientRequest = clientRequest with { AuthenticatedClient = clientInfo };

            // RFC 9126 section 3: a method carrying no client_id in the form sends `request` alone, so the object is
            // read for the authenticated client; plain parameters still require client_id (section 2.1)
            if (authorizationRequest is { Request: not null, ClientId: null })
                authorizationRequest = authorizationRequest with { ClientId = clientInfo.ClientId };
        }

        var fetchResult = await fetcher.FetchAsync(authorizationRequest with { IsBeingPushed = true });

        if (fetchResult.TryGetFailure(out var fetchError))
            return new AuthorizationError(authorizationRequest, fetchError);

        // RFC 9126 section 2.1 forbids request_uri in a pushed request, and strict request object processing rebuilds
        // the request from the object alone, so the one sent beside the object is carried on for the validator to refuse
        var fetched = fetchResult.GetSuccess();
        authorizationRequest = fetched with { RequestUri = fetched.RequestUri ?? authorizationRequest.RequestUri };

        var validationResult = await validator.ValidateAsync(authorizationRequest, clientRequest);

        return await validationResult.MatchAsync(
            onSuccess: processor.ProcessAsync,
            onFailure: error => Task.FromResult<AuthorizationResponse>(
                new AuthorizationError(authorizationRequest, error)));
    }
}
