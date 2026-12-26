// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Endpoints.DynamicClientManagement.Interfaces;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Model;
using Abblix.Utils;
using Microsoft.AspNetCore.Http;

namespace Abblix.Oidc.Server.AspNetCore.Formatters;

/// <summary>
/// Formatter for responses to client removal requests.
/// </summary>
/// <typeparam name="TResult">The transport's result type: an MVC action result or a Minimal API result.</typeparam>
/// <param name="results">Creates the results of the transport.</param>
/// <param name="tenantAccessor">Names the tenant the request is served at.</param>
internal sealed class RemoveClientResponseFormatter<TResult>(IResultFactory<TResult> results, ITenantAccessor tenantAccessor)
    : IRemoveClientResponseFormatter<TResult>
    where TResult : class
{
    /// <summary>
    /// Asynchronously formats the response for a client removal request.
    /// </summary>
    /// <param name="request">The client request.</param>
    /// <param name="response">The response to the client removal request.</param>
    /// <returns>
    /// A task that returns the formatted action result.
    /// </returns>
    public Task<TResult> FormatResponseAsync(
        ClientRequest request,
        Result<RemoveClientSuccessfulResponse, OidcError> response)
        => Task.FromResult(response.Match(
            onSuccess: _ => results.Empty(StatusCodes.Status204NoContent),
            onFailure: error => results.Format(
                error, StatusCodes.Status400BadRequest, ClientManagementRealm.Of(error, tenantAccessor))));
}
