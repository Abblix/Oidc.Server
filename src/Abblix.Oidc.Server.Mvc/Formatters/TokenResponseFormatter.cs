// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.AspNetCore.Formatters;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.Mvc.ActionResults;
using Abblix.Utils;
using Microsoft.AspNetCore.Mvc;

namespace Abblix.Oidc.Server.Mvc.Formatters;

/// <summary>
/// Formatter for token responses.
/// </summary>
/// <param name="tenantAccessor">Names the tenant the request is served at.</param>
public class TokenResponseFormatter(ITenantAccessor tenantAccessor) : ITokenResponseFormatter<ActionResult>
{
    private readonly TokenResponseFormatter<ActionResult> _shared = new(ActionResultFactory.Instance, tenantAccessor);

    /// <summary>
    /// Asynchronously formats the response for a token request.
    /// </summary>
    /// <param name="request">The token request.</param>
    /// <param name="response">The response from the token endpoint.</param>
    /// <returns>
    /// A task that returns the formatted token response.
    /// </returns>
    public Task<ActionResult> FormatResponseAsync(
        TokenRequest request,
        Result<TokenIssued, OidcError> response)
        => _shared.FormatResponseAsync(request, response);
}
