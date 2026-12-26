// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Endpoints.Revocation.Interfaces;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Model;
using Abblix.Utils;
using Microsoft.AspNetCore.Http;

namespace Abblix.Oidc.Server.AspNetCore.Formatters;

/// <summary>
/// Formatter for responses to token revocation requests.
/// </summary>
/// <typeparam name="TResult">The transport's result type: an MVC action result or a Minimal API result.</typeparam>
/// <param name="results">Creates the results of the transport.</param>
/// <param name="tenantAccessor">Names the tenant the request is served at.</param>
internal sealed class RevocationResponseFormatter<TResult>(IResultFactory<TResult> results, ITenantAccessor tenantAccessor)
    : IRevocationResponseFormatter<TResult>
    where TResult : class
{
    /// <summary>
    /// Asynchronously formats the response for a token revocation request.
    /// </summary>
    /// <remarks>
    /// This method handles different types of revocation responses and formats them
    /// into appropriate HTTP action results.
    /// </remarks>
    /// <param name="request">The token revocation request.</param>
    /// <param name="response">The response to the token revocation request.</param>
    /// <returns>
    /// A task that returns the formatted action result.
    /// </returns>
    public Task<TResult> FormatResponseAsync(RevocationRequest request, Result<TokenRevoked, OidcError> response)
    {
        return Task.FromResult(response.Match(
            onSuccess: _ => results.Empty(StatusCodes.Status200OK),
            // RFC 7009 section 2.2.1 defers to RFC 6749 section 5.2 for error semantics, so the shared formatter
            // applies: invalid_client becomes a 401 with a Basic challenge where one is owed, other errors stay 400.
            onFailure: error => results.Format(error, StatusCodes.Status400BadRequest, tenantAccessor.CurrentTenant().IssuerAsWritten())));
    }
}
