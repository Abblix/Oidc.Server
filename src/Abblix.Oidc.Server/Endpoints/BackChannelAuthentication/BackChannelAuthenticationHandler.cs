// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.BackChannelAuthentication.Interfaces;
using Abblix.Oidc.Server.Endpoints.BackChannelAuthentication.RequestFetching;
using Abblix.Oidc.Server.Features.ClientAuthentication;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.PairwiseIdentifiers;
using Abblix.Oidc.Server.Model;
using Abblix.Utils;

namespace Abblix.Oidc.Server.Endpoints.BackChannelAuthentication;

/// <summary>
/// Default <see cref="IBackChannelAuthenticationHandler"/> implementation that drives the CIBA endpoint
/// pipeline as client authentication -&gt; fetch (request object resolution) -&gt; validation -&gt; processing,
/// short-circuiting on the first error so that subsequent stages never see invalid input.
/// </summary>
/// <param name="fetcher">Resolves the effective request, in particular substituting parameters carried in
/// a signed Request Object per CIBA Core 1.0 §7.1.1.</param>
/// <param name="validator">Validates the resolved request against client metadata and protocol rules.</param>
/// <param name="processor">Persists the authentication request and produces the
/// <c>auth_req_id</c>/<c>expires_in</c>/<c>interval</c> response.</param>
/// <param name="clientAuthenticator">Authenticates the client before anything it sent is read. Without it the
/// validation authenticates the client, after the request object is read.</param>
public class BackChannelAuthenticationHandler(
    IBackChannelAuthenticationRequestFetcher fetcher,
    IBackChannelAuthenticationRequestValidator validator,
    IBackChannelAuthenticationRequestProcessor processor,
    IClientAuthenticator? clientAuthenticator = null) : IBackChannelAuthenticationHandler
{
    /// <summary>
    /// Runs the fetch-validate-process pipeline for a CIBA request and returns the resulting success
    /// payload or an <see cref="OidcError"/> from the first failing stage.
    /// </summary>
    /// <param name="request">The parsed CIBA authentication request as received on the wire.</param>
    /// <param name="clientRequest">Transport metadata used for client authentication and validation.</param>
    public async Task<Result<BackChannelAuthenticationSuccess, OidcError>> HandleAsync(
        BackChannelAuthenticationRequest request,
        ClientRequest clientRequest)
    {
        // CIBA Core 1.0 section 7.2: authenticate before reading the request object, so nothing is decrypted for an
        // unauthenticated caller
        if (clientAuthenticator is not null)
        {
            var authenticated = await AuthenticateAsync(clientAuthenticator, clientRequest);
            if (authenticated.TryGetFailure(out var refusal))
                return refusal;

            var clientInfo = authenticated.GetSuccess();
            request = request with { AuthenticatedClient = clientInfo };
            clientRequest = clientRequest with { AuthenticatedClient = clientInfo };
        }

        var fetchResult = await fetcher.FetchAsync(request);
        if (fetchResult.TryGetSuccess(out var fetchedRequest))
        {
            request = fetchedRequest;
        }
        else if (fetchResult.TryGetFailure(out var error))
        {
            return new OidcError(error.Error, error.ErrorDescription);
        }

        var validationResult = await validator.ValidateAsync(request, clientRequest);
        return await validationResult.BindAsync(processor.ProcessAsync);
    }

    /// <summary>
    /// Authenticates the client and tells whether the backchannel authentication flow is open to it.
    /// </summary>
    internal static async Task<Result<ClientInfo, OidcError>> AuthenticateAsync(
        IClientAuthenticator clientAuthenticator,
        ClientRequest clientRequest)
    {
        var clientInfo = await clientAuthenticator.TryAuthenticateClientAsync(clientRequest);
        if (clientInfo == null)
        {
            // CIBA Core 1.0 section 13 lists invalid_client under HTTP 401: "Client authentication failed"
            return new OidcError(ErrorCodes.InvalidClient, "The client is not authorized");
        }

        // Judged before the request object is read too, so a caller naming a client the flow is not open to, a public
        // client of another flow above all, has nothing decrypted either
        if (WhyNotOpenToTheFlow(clientInfo) is { } refusal)
            return refusal;

        return clientInfo;
    }

    /// <summary>
    /// Why the authenticated client may not use the backchannel authentication flow, or null when it may.
    /// </summary>
    private static OidcError? WhyNotOpenToTheFlow(ClientInfo clientInfo)
    {
        // CIBA Core 1.0 section 7.1: "The Client MUST authenticate to the Backchannel Authentication Endpoint",
        // which a client registered with the method "none" does not.
        if (!clientInfo.EffectiveGrantTypes.Contains(GrantTypes.Ciba) ||
            ConfidentialGrantTypes.Refuses(clientInfo.TokenEndpointAuthMethod, GrantTypes.Ciba))
        {
            return new OidcError(
                ErrorCodes.UnauthorizedClient, "The Client is not authorized to use this authentication flow");
        }

        if (string.IsNullOrEmpty(clientInfo.BackChannelTokenDeliveryMode))
        {
            // The client has authenticated, so this is not invalid_client (a 401 challenging credentials that
            // worked): CIBA Core 1.0 section 13, unauthorized_client
            return new OidcError(
                ErrorCodes.UnauthorizedClient,
                "The client is not properly configured for backchannel authentication. " +
                "A token delivery mode (poll, ping, or push) must be specified.");
        }

        // A pairwise client is given an end user's identifier only within its sector
        if (!PairwiseSectors.Admits(clientInfo, GrantTypes.Ciba))
        {
            return new OidcError(
                ErrorCodes.UnauthorizedClient,
                "The client is not authorized to use this authentication flow, as its sector is not proven for it");
        }

        return null;
    }
}
