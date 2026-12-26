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

namespace Abblix.Oidc.Server.AspNetCore.Formatters;

/// <summary>
/// Provides a response formatter for reading client responses.
/// </summary>
/// <typeparam name="TResult">The transport's result type: an MVC action result or a Minimal API result.</typeparam>
/// <param name="results">Creates the results of the transport.</param>
/// <param name="clientUriBuilder">Builds the URL of the client's configuration endpoint.</param>
/// <param name="tenantAccessor">Names the tenant the request is served at, whose issuer is the realm of a bare challenge.</param>
internal sealed class ReadClientResponseFormatter<TResult>(
    IResultFactory<TResult> results,
    RegistrationClientUriBuilder clientUriBuilder,
    ITenantAccessor tenantAccessor)
    : IReadClientResponseFormatter<TResult>
    where TResult : class
{
    /// <summary>
    /// Formats a response for reading a client asynchronously.
    /// </summary>
    /// <param name="request">The client request.</param>
    /// <param name="response">The client response model.</param>
    /// <returns>
    /// A <see cref="Task"/> representing the asynchronous operation, with the formatted response as an <typeparamref name="TResult"/>.
    /// </returns>
    /// <remarks>
    /// This method is used to format the response for reading a client.
    /// Depending on the response type, it creates different types of TResult to be returned to the client.
    /// </remarks>
    public Task<TResult> FormatResponseAsync(
        ClientRequest request,
        Result<ReadClientSuccessfulResponse, OidcError> response)
    {
        return Task.FromResult(response.Match(
            success => results.Object(success with
            {
                RegistrationClientUri = success.RegistrationAccessToken.HasValue()
                    ? clientUriBuilder.Build(success.ClientId)
                    : null
            }),
            error => results.Format(error, StatusCodes.Status404NotFound, ClientManagementRealm.Of(error, tenantAccessor))));
    }
}
