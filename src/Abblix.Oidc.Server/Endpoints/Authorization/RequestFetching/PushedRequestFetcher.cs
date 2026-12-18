// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Features.MultiTenancy;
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
/// <param name="consumedRequestUris">The flows that ended, whose remaining pages are refused.</param>
public class PushedRequestFetcher(
    IOptionsSnapshot<OidcOptions> options,
    IAuthorizationRequestStorage authorizationRequestStorage,
    IConsumedRequestUriRegistry consumedRequestUris) : IAuthorizationRequestFetcher
{
    /// <summary>
    /// Asynchronously retrieves the pushed authorization request object associated with the specified URN.
    /// </summary>
    /// <param name="tenant">The tenant the request is served at.</param>
    /// <param name="request">
    /// The authorization request containing a URN from which to fetch the stored pushed authorization request object.
    /// </param>
    /// <param name="clients">The clients the request names, each found once: the answers are fixed for this request.
    /// The client's registration says whether it has to push its requests.</param>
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
    public async Task<Result<AuthorizationRequest, AuthorizationRequestValidationError>> FetchAsync(
        TenantDefinition tenant,
        AuthorizationRequest request,
        IClientInfoProvider clients)
    {
        if (request is { RequestUri: { } requestUrn } &&
            requestUrn.OriginalString.StartsWith(RequestUrn.Prefix))
        {
            return await FetchPushedAsync(tenant, requestUrn, request.ClientId);
        }

        // RFC 9126 section 4: where PAR is required, a request without a request_uri from the PAR endpoint is refused
        // with invalid_request.
        if (options.Value.RequirePushedAuthorizationRequests)
        {
            return ErrorFactory.InvalidRequest("The Pushed Authorization Request (PAR) is required");
        }

        if (await ClientRequiresPushedRequestsAsync(tenant, request.ClientId, clients))
        {
            return ErrorFactory.InvalidRequest(
                "The client is required to use Pushed Authorization Requests (PAR)");
        }

        return request;
    }

    /// <summary>
    /// Fetches the request stored under the URN, refusing a page of a flow that already ended and a request that
    /// names a client other than the one that pushed it.
    /// </summary>
    /// <remarks>
    /// RFC 9126 section 4 validates a request arising from a pushed one as any other, and RFC 9101 section 6.3
    /// requires the client_id the request names and the one inside the request to be identical. The query's value
    /// is dropped in favor of the pushed one, so without this comparison the mismatch would pass unseen.
    /// </remarks>
    private async Task<Result<AuthorizationRequest, AuthorizationRequestValidationError>> FetchPushedAsync(
        TenantDefinition tenant,
        Uri requestUrn,
        string? namedClientId)
    {
        // Not consumed here (RFC 9126 section 7.3 one-time use), or a refresh or back button mid-flow would fail: the
        // cache TTL and the code-issuing decorator enforce it.
        var requestObject = await authorizationRequestStorage.TryGetAsync(tenant, requestUrn, shouldRemove: false);

        // A page of a flow that already ended with a code, as a refresh of the page made
        if (requestObject?.OriginRequestUri is { } originRequestUri &&
            await consumedRequestUris.IsConsumedAsync(tenant, originRequestUri))
        {
            return ErrorFactory.InvalidRequestUri($"The request by {requestUrn} has already been used");
        }

        return requestObject switch
        {
            null => ErrorFactory.InvalidRequestUri($"Can't find a request by {requestUrn}"),

            _ when namedClientId != null && requestObject.ClientId != namedClientId
                => ErrorFactory.InvalidRequestUri(
                    $"The request by {requestUrn} was pushed by a different client than the one this request names"),

            // The URN travels in its own field (RequestUri would fail the next fetcher's https check), and the first one
            // is kept across stored pages so it is consumed at code issuance.
            _ => requestObject with
            {
                PushedRequestUri = requestUrn,
                OriginRequestUri = requestObject.OriginRequestUri ?? requestUrn,
            },
        };
    }

    /// <summary>
    /// Whether the client is required to start its authorization flows by a pushed request.
    /// </summary>
    /// <remarks>
    /// RFC 9126 section 6: the per-client require_pushed_authorization_requests metadata makes PAR the
    /// only way for this client to start an authorization flow, independent of the server-wide
    /// flag. A code-only/high-assurance profile (FAPI 2.0) imposes the same requirement on the
    /// client even when neither the server-wide flag nor the per-client metadata is set - the
    /// profile tightens and the granular toggle cannot weaken it. Enforced here (not in the shared
    /// context-validator pipeline) because this fetcher participates only in the authorization
    /// endpoint's chain - the PAR endpoint itself runs a different fetcher set and must not trip
    /// over the requirement it is there to satisfy.
    /// The rule is a predicate method of its own, so the fetch above reads as the order of checks it performs.
    /// </remarks>
    private static async Task<bool> ClientRequiresPushedRequestsAsync(
        TenantDefinition tenant,
        string? clientId,
        IClientInfoProvider clients)
    {
        if (clientId is null)
            return false;

        if (!(await clients.FindClientAsync(tenant, clientId)).TryGetSuccess(out var clientInfo))
            return false;

        return clientInfo.RequirePushedAuthorizationRequests ||
               SecurityProfileRequirements.For(clientInfo, tenant.DefaultSecurityProfile)
                   .RequirePushedAuthorizationRequests;
    }
}
