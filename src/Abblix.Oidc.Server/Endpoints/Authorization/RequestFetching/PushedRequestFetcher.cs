// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Utils;
using Abblix.Oidc.Server.Endpoints.Authorization.Interfaces;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Authorization.Validation;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Licensing;
using Abblix.Oidc.Server.Features.Storages;
using Abblix.Oidc.Server.Model;
using Microsoft.Extensions.Options;

namespace Abblix.Oidc.Server.Endpoints.Authorization.RequestFetching;

/// <summary>
/// Fetches pushed authorization request objects identified by a URN (Uniform Resource Name) from a storage system.
/// </summary>
/// <param name="options">
/// Provides configuration options for the OIDC server, such as whether PAR is required.</param>
/// <param name="authorizationRequestStorage">
/// The storage system used to retrieve pushed authorization request objects.</param>
/// <param name="clientInfoProvider">
/// Resolves the requesting client's registration to enforce the per-client PAR requirement.</param>
public class PushedRequestFetcher(
    IOptionsSnapshot<OidcOptions> options,
    IAuthorizationRequestStorage authorizationRequestStorage,
    IClientInfoProvider clientInfoProvider) : IAuthorizationRequestFetcher
{
    /// <summary>
    /// Asynchronously retrieves the pushed authorization request object associated with the specified URN.
    /// </summary>
    /// <param name="request">
    /// The authorization request containing a URN from which to fetch the stored pushed authorization request object.
    /// </param>
    /// <returns>
    /// A task representing the asynchronous operation. The task result contains the fetched pushed authorization
    /// request object or an error if not found.
    /// </returns>
    /// <remarks>
    /// This method checks if the provided authorization request contains a URN that references a pushed authorization
    /// request stored in the system. If the URN is valid and corresponds to a stored request, the method retrieves
    /// and returns the request object. If the request object cannot be found or the URN is invalid,
    /// an error is returned.
    /// Additionally, it checks the server configuration to enforce the Pushed Authorization Request (PAR) requirement.
    /// </remarks>
    public async Task<Result<AuthorizationRequest, AuthorizationRequestValidationError>> FetchAsync(AuthorizationRequest request)
    {
        // If the request contains a URN, attempt to retrieve the pushed authorization request from storage
        if (request is { RequestUri: { } requestUrn } &&
            requestUrn.OriginalString.StartsWith(RequestUrn.Prefix))
        {
            // Not consumed here, or a refresh mid-flow would fail. The decorator consumes this URN, and no other of the same
            // flow, once it is answered with a code or token or the request comes back stamped for a page.
            var requestObject = await authorizationRequestStorage.TryGetAsync(requestUrn, shouldRemove: false);
            return requestObject switch
            {
                null => ErrorFactory.InvalidRequestUri($"Can't find a request by {requestUrn}"),

                // RFC 9101 section 6.3, applied by RFC 9126 section 4: both client_id values must be identical
                _ when request.ClientId != null && requestObject.ClientId != request.ClientId
                    => ErrorFactory.InvalidRequestUri(
                        $"The request by {requestUrn} was pushed by a different client than the one this request names"),

                // Carry the URN forward on a dedicated, non-wire field - not RequestUri, whose https
                // validation a urn: value would fail in the next fetcher - so the validator can surface it
                // on ValidAuthorizationRequest and the single-use decorator can consume it.
                _ => requestObject with { PushedRequestUri = requestUrn },
            };
        }

        // RFC 9126 section 4: where PAR is the only way in, the server "will refuse, using the "invalid_request" error
        // code, to process any request to the authorization endpoint that does not have a "request_uri" parameter
        // with a value obtained from the PAR endpoint"
        if (options.Value.RequirePushedAuthorizationRequests)
        {
            return ErrorFactory.InvalidRequest("The Pushed Authorization Request (PAR) is required");
        }

        if (await WhyRefusedAsync(request, clientInfoProvider, options.Value) is { } refusal)
            return refusal;

        // If no URN is provided and PAR is not required, return the original request
        return request;
    }

    /// <summary>
    /// The refusal of a request that was not pushed although the client it names has to push, or null.
    /// </summary>
    /// <remarks>
    /// RFC 9126 section 6: the per-client require_pushed_authorization_requests metadata makes PAR the
    /// only way for this client to start an authorization flow, independent of the server-wide
    /// flag. A code-only/high-assurance profile (FAPI 2.0) imposes the same requirement on the
    /// client even when neither the server-wide flag nor the per-client metadata is set - the
    /// profile tightens and the granular toggle cannot weaken it. Enforced by fetchers (not in the shared
    /// context-validator pipeline) because they participate only in the authorization
    /// endpoint's chain - the PAR endpoint itself runs a different fetcher set and must not trip
    /// over the requirement it is there to satisfy.
    /// </remarks>
    internal static async Task<AuthorizationRequestValidationError?> WhyRefusedAsync(
        AuthorizationRequest request,
        IClientInfoProvider clientInfoProvider,
        OidcOptions options)
    {
        if (request.ClientId is { } clientId &&
            await clientInfoProvider.TryFindClientAsync(clientId).WithLicenseCheck() is { } clientInfo &&
            (clientInfo.RequirePushedAuthorizationRequests ||
             SecurityProfileRequirements.For(clientInfo, options.DefaultSecurityProfile)
                 .RequirePushedAuthorizationRequests))
        {
            return ErrorFactory.InvalidRequest(
                "The client is required to use Pushed Authorization Requests (PAR)");
        }

        return null;
    }
}
