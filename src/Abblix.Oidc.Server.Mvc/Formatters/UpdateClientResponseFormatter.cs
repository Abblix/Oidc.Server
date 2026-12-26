// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.AspNetCore;
using Abblix.Oidc.Server.AspNetCore.Formatters;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Endpoints.DynamicClientManagement.Interfaces;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.Mvc.ActionResults;
using Abblix.Utils;
using Microsoft.AspNetCore.Mvc;

namespace Abblix.Oidc.Server.Mvc.Formatters;

/// <summary>
/// Provides a response formatter for update client responses per RFC 7592 Section 2.2.
/// </summary>
/// <param name="clientUriBuilder">Builds the URL of the client's configuration endpoint.</param>
/// <param name="tenantAccessor">Names the tenant the request is served at, whose issuer is the realm of a bare challenge.</param>
public class UpdateClientResponseFormatter(
    RegistrationClientUriBuilder clientUriBuilder,
    ITenantAccessor tenantAccessor) : IUpdateClientResponseFormatter<ActionResult>
{
    private readonly UpdateClientResponseFormatter<ActionResult> _shared = new(
        ActionResultFactory.Instance,
        clientUriBuilder,
        tenantAccessor);

    /// <summary>
    /// Formats a response for updating a client asynchronously.
    /// </summary>
    /// <param name="request">The client update request.</param>
    /// <param name="response">The client response model.</param>
    /// <returns>
    /// A <see cref="Task"/> representing the asynchronous operation, with the formatted response as an <see cref="ActionResult"/>.
    /// Per RFC 7592, returns 200 OK with updated client configuration on success.
    /// </returns>
    public Task<ActionResult> FormatResponseAsync(UpdateClientRequest request, Result<ReadClientSuccessfulResponse, OidcError> response)
        => _shared.FormatResponseAsync(request, response);
}
