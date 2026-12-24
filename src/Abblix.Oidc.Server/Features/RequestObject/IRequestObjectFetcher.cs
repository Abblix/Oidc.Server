// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Utils;

namespace Abblix.Oidc.Server.Features.RequestObject;

/// <summary>
/// Defines the interface for fetching and processing JWT request objects, validating their content
/// and binding their payloads to a request model.
/// This is typically used in OpenID Connect flows where request parameters are passed as JWTs.
/// </summary>
public interface IRequestObjectFetcher
{
    /// <summary>
    /// Fetches and processes the request object by validating its JWT and binding the payload to the request model.
    /// </summary>
    /// <typeparam name="T">The type of the request model.</typeparam>
    /// <param name="request">The initial request model to bind the JWT payload to.</param>
    /// <param name="requestObject">The JWT contained within the request, if any.</param>
    /// <param name="requiredSigningAlgorithm">Optional selector returning the algorithm the resolved
    /// client registered for this kind of request object (e.g. <c>request_object_signing_alg</c> for
    /// authorization requests or <c>backchannel_authentication_request_signing_alg</c> for CIBA). When
    /// it returns a non-empty value, a request object whose <c>alg</c> differs is rejected.</param>
    /// <returns>
    /// A task representing the asynchronous operation. The task result contains a <see cref="Result{T, AuthError}"/> object,
    /// which either represents a successfully processed request or an error indicating issues with the JWT validation.
    /// </returns>
    /// <remarks>
    /// This method is responsible for decoding and validating the JWT contained in the request. If the JWT is valid,
    /// the payload is bound to the request model.
    /// If the JWT is invalid or not present, an appropriate error result is returned.
    /// The client the object was issued by is not compared with any other: a caller knowing which client the request is
    /// for passes it to the other overload.
    /// </remarks>
    Task<Result<T, OidcError>> FetchAsync<T>(
        T request,
        string? requestObject,
        Func<ClientInfo, string?>? requiredSigningAlgorithm = null)
        where T : class;

    /// <summary>
    /// Fetches and processes the request object as the other overload does, and refuses one issued by a client other
    /// than the one the request names.
    /// </summary>
    /// <typeparam name="T">The type of the request model.</typeparam>
    /// <param name="client">The client the request names outside the object, or null.</param>
    /// <param name="request">The initial request model to bind the JWT payload to.</param>
    /// <param name="requestObject">The JWT contained within the request, if any.</param>
    /// <param name="requiredSigningAlgorithm">An optional selector returning the signing algorithm the
    /// request object must use for a given client, or <c>null</c> to impose no per-client requirement.</param>
    /// <returns>The request with the object applied, or why the object is refused.</returns>
    /// <remarks>
    /// The default body calls the other overload and judges the client it hands to
    /// <paramref name="requiredSigningAlgorithm"/>.
    /// </remarks>
    async Task<Result<T, OidcError>> FetchAsync<T>(
        ClientInfo? client,
        T request,
        string? requestObject,
        Func<ClientInfo, string?>? requiredSigningAlgorithm)
        where T : class
    {
        OidcError? refusal = null;
        var result = await FetchAsync(request, requestObject, issuer =>
        {
            refusal = RequestObjectFetcher.IssuedByAnotherClient(client, issuer);
            return requiredSigningAlgorithm?.Invoke(issuer);
        });

        return refusal is null ? result : refusal;
    }
}
