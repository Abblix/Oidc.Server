// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Endpoints.Authorization.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Model;
using Abblix.Utils;
using Microsoft.Extensions.Options;

namespace Abblix.Oidc.Server.Endpoints.Authorization.RequestFetching;

/// <summary>
/// Asks once more whether the client has to push its requests, after the request object was read: the object may be the
/// only place that names the client.
/// </summary>
/// <param name="options">The server's options, which carry the default security profile.</param>
/// <param name="clientInfoProvider">Finds the client the resolved request names.</param>
internal sealed class PushedRequestRequirementFetcher(
    IOptionsSnapshot<OidcOptions> options,
    IClientInfoProvider clientInfoProvider) : IAuthorizationRequestFetcher
{
    /// <summary>
    /// Returns the resolved request as it is, or the refusal of one that had to be pushed and was not.
    /// </summary>
    /// <param name="request">The request with its request object applied.</param>
    public async Task<Result<AuthorizationRequest, AuthorizationRequestValidationError>> FetchAsync(
        AuthorizationRequest request)
    {
        if (request.PushedRequestUri is null &&
            await PushedRequestFetcher.WhyRefusedAsync(request, clientInfoProvider, options.Value) is { } refusal)
        {
            return refusal;
        }

        return request;
    }
}
