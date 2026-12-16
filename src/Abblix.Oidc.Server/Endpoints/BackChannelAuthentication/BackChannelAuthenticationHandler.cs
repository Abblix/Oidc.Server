// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Common.Validation;
using Abblix.Oidc.Server.Endpoints.BackChannelAuthentication.Interfaces;
using Abblix.Oidc.Server.Endpoints.BackChannelAuthentication.RequestFetching;
using Abblix.Oidc.Server.Features.ClientAuthentication;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.PairwiseIdentifiers;
using Abblix.Oidc.Server.Model;
using Abblix.Utils;

namespace Abblix.Oidc.Server.Endpoints.BackChannelAuthentication;

/// <summary>
/// Default <see cref="IBackChannelAuthenticationHandler"/> implementation that drives the CIBA endpoint
/// pipeline as client authentication -&gt; fetch (request object resolution) -&gt; validation -&gt; processing,
/// short-circuiting on the first error so that subsequent stages never see invalid input.
/// </summary>
/// <param name="clientAuthenticator">Authenticates the client before anything it sent is read.</param>
/// <param name="fetcher">Resolves the effective request, in particular substituting parameters carried in
/// a signed Request Object per CIBA Core 1.0 section 7.1.1.</param>
/// <param name="validator">Validates the resolved request against client metadata and protocol rules.</param>
/// <param name="processor">Persists the authentication request and produces the
/// <c>auth_req_id</c>/<c>expires_in</c>/<c>interval</c> response.</param>
/// <param name="clientInfoProvider">The client store, asked through a lookup made for each request.</param>
public class BackChannelAuthenticationHandler(
    IClientAuthenticator clientAuthenticator,
    IClientInfoProvider clientInfoProvider,
    IBackChannelAuthenticationRequestFetcher fetcher,
    IBackChannelAuthenticationRequestValidator validator,
    IBackChannelAuthenticationRequestProcessor processor) : IBackChannelAuthenticationHandler
{
    /// <summary>
    /// Runs the fetch-validate-process pipeline for a CIBA request and returns the resulting success
    /// payload or an <see cref="OidcError"/> from the first failing stage.
    /// </summary>
    /// <param name="tenant">The tenant the request is served at.</param>
    /// <param name="request">The parsed CIBA authentication request as received on the wire.</param>
    /// <param name="clientRequest">Transport metadata used for client authentication and validation.</param>
    public async Task<Result<BackChannelAuthenticationSuccess, OidcError>> HandleAsync(
        TenantDefinition tenant,
        BackChannelAuthenticationRequest request,
        ClientRequest clientRequest)
    {
        // CIBA Core 1.0 section 7.2: authenticate before reading the request object, so nothing is decrypted for an
        // unauthenticated caller. A repeated Authorization header is invalid_request first, not a failed attempt.
        if (clientRequest.HasMoreThanOneAuthorizationHeader)
            return ErrorFactory.MoreThanOneAuthorizationHeader;

        var clients = new RequestScopedClientInfoProvider(clientInfoProvider);
        var authenticated = await clientAuthenticator.TryAuthenticateClientAsync(tenant, clientRequest, clients);
        if (!authenticated.TryGetSuccess(out var clientInfo))
        {
            // RFC 6749 section 5.2 names a request that "utilizes more than one mechanism for authenticating the
            // client" an invalid_request, not a failed authentication
            if (authenticated.GetFailure() is MoreThanOneClientAuthenticationMethodError moreThanOneMethod)
                return moreThanOneMethod;

            // CIBA Core 1.0 section 13 lists invalid_client under HTTP 401: "Client authentication failed"
            return BasicChallenge.InvalidClient(clientRequest, "The client is not authorized");
        }

        // Judged before the request object is read too, so a caller naming a client the flow is not open to, a public
        // client of another flow above all, has nothing decrypted either
        if (WhyNotOpenToTheFlow(clientInfo) is { } refusal)
            return refusal;

        var fetchResult = await fetcher.FetchAsync(tenant, clientInfo, request);
        if (fetchResult.TryGetSuccess(out var fetchedRequest))
        {
            request = fetchedRequest;
        }
        else if (fetchResult.TryGetFailure(out var error))
        {
            return new OidcError(error.Error, error.ErrorDescription);
        }

        var validationResult = await validator.ValidateAsync(tenant, clientInfo, request, clientRequest);
        return await validationResult.BindAsync(valid => processor.ProcessAsync(tenant, valid));
    }

    /// <summary>
    /// Why the authenticated client may not use the backchannel authentication flow, or null when it may.
    /// </summary>
    private static OidcError? WhyNotOpenToTheFlow(ClientInfo clientInfo)
    {
        // CIBA Core 1.0 sections 7.1 and 13: a client registered with method "none" authenticates nobody, so the flow
        // is closed to it with unauthorized_client.
        if (!clientInfo.MayUseGrantType(GrantTypes.Ciba) ||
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

        // The only gate push has before a user is notified, as its tokens never come back through this client's own
        // request
        if (!PairwiseSectors.Admits(clientInfo, GrantTypes.Ciba))
        {
            return new OidcError(
                ErrorCodes.UnauthorizedClient,
                "The client is not authorized to use this authentication flow, as its sector is not proven for it");
        }

        return null;
    }
}
