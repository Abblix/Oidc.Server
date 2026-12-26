// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.AspNetCore.Formatters;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.Mvc.ActionResults;
using Abblix.Utils;
using Microsoft.AspNetCore.Mvc;

namespace Abblix.Oidc.Server.Mvc.Formatters;

/// <summary>
/// Handles the formatting of responses for back-channel authentication requests.
/// This class ensures that the appropriate HTTP responses are generated based on the type of back-channel
/// authentication response, encapsulating success or error scenarios as defined by OAuth 2.0 standards.
/// </summary>
public class BackChannelAuthenticationResponseFormatter(
    ITenantAccessor tenantAccessor) : IBackChannelAuthenticationResponseFormatter<ActionResult>
{
    private readonly BackChannelAuthenticationResponseFormatter<ActionResult> _shared = new(
        ActionResultFactory.Instance,
        tenantAccessor);

    /// <summary>
    /// This method transforms the back-channel authentication response into a suitable HTTP response,
    /// ensuring that different outcomes (success or various types of errors) are appropriately represented
    /// as HTTP status codes and payloads.
    /// </summary>
    /// <param name="request">The original back-channel authentication request that triggered the response.</param>
    /// <param name="clientRequest">The client request containing authentication details.</param>
    /// <param name="response">The back-channel authentication response result that needs to be formatted into an HTTP result.
    /// </param>
    /// <returns>A <see cref="Task"/> representing the asynchronous operation,
    /// with the formatted response as an <see cref="ActionResult"/>.</returns>
    /// <remarks>
    /// This method formats successful authentication requests as <c>200 OK</c>,
    /// a device handler's refusal as <c>401 Unauthorized</c> or <c>403 Forbidden</c>,
    /// and every other error as the token endpoint formats it (<c>invalid_client</c> as 401, the rest as 400).
    /// Per RFC 9110 Section 11.6.1, all <c>401</c> responses include a <c>WWW-Authenticate</c> header
    /// matching the client's authentication scheme per RFC 6749 Section 5.2.
    /// </remarks>
    public Task<ActionResult> FormatResponseAsync(
        BackChannelAuthenticationRequest request,
        ClientRequest clientRequest,
        Result<BackChannelAuthenticationSuccess, OidcError> response)
        => _shared.FormatResponseAsync(request, clientRequest, response);
}
