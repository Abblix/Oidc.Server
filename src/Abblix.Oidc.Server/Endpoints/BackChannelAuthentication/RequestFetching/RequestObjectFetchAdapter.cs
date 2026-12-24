// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.RequestObject;
using Abblix.Oidc.Server.Model;
using Abblix.Utils;

namespace Abblix.Oidc.Server.Endpoints.BackChannelAuthentication.RequestFetching;

/// <summary>
/// Adapts the generic <see cref="IRequestObjectFetcher"/> (signed-JWT Request Object handling) to the
/// CIBA-specific <see cref="IBackChannelAuthenticationRequestFetcher"/> contract, passing the request's
/// <c>request</c> parameter through unchanged for JWT validation and parameter merging.
/// </summary>
/// <param name="requestObjectFetcher">Validates the JWT Request Object and merges its claims into the
/// outer request model.</param>
public class RequestObjectFetchAdapter(IRequestObjectFetcher requestObjectFetcher) : IBackChannelAuthenticationRequestFetcher
{
    /// <summary>
    /// Delegates to the underlying request-object fetcher, passing <c>request.Request</c> as the JWT to
    /// be validated and merged into the outer model. The issuer is carried on for the validation to compare where the
    /// authenticated client did not arrive with the request.
    /// </summary>
    public async Task<Result<BackChannelAuthenticationRequest, OidcError>> FetchAsync(
        BackChannelAuthenticationRequest request)
    {
        ClientInfo? issuer = null;
        var result = await requestObjectFetcher.FetchAsync(
            request.AuthenticatedClient,
            request,
            request.Request,
            signer =>
            {
                issuer = signer;
                return signer.BackChannelAuthenticationRequestSigningAlg;
            });

        // CIBA Core 1.0 section 13 has no invalid_request_object, so an unacceptable signed request is invalid_request.
        return result
            .MapSuccess(merged => request.AuthenticatedClient is null
                ? merged with { RequestObjectIssuer = issuer }
                : merged)
            .MapFailure(error => new OidcError(ErrorCodes.InvalidRequest, error.ErrorDescription));
    }
}
