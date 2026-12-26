// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.AspNetCore.Formatters;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Endpoints.UserInfo.Interfaces;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.Tokens.Formatters;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.Mvc.ActionResults;
using Abblix.Utils;
using Microsoft.AspNetCore.Mvc;

namespace Abblix.Oidc.Server.Mvc.Formatters;

/// <summary>
/// Formatter for user information responses.
/// </summary>
/// <param name="clock">Stamps the issue time of a UserInfo JWT.</param>
/// <param name="clientJwtFormatter">Signs and encrypts a UserInfo JWT for its client.</param>
/// <param name="tenantAccessor">Names the tenant the request is served at.</param>
/// <param name="interactionIds">Decides the <c>x-fapi-interaction-id</c> the response carries.</param>
public class UserInfoResponseFormatter(
    TimeProvider clock,
    IClientJwtFormatter clientJwtFormatter,
    ITenantAccessor tenantAccessor,
    IFapiInteractionIdResolver interactionIds) : IUserInfoResponseFormatter<ActionResult>
{
    private readonly UserInfoResponseFormatter<ActionResult> _shared = new(
        ActionResultFactory.Instance,
        clock,
        clientJwtFormatter,
        tenantAccessor,
        interactionIds);

    /// <summary>
    /// Asynchronously formats the response for a user information request.
    /// </summary>
    /// <remarks>
    /// This method handles different types of user information responses and formats them
    /// into appropriate HTTP action results.
    /// </remarks>
    /// <param name="request">The user information request.</param>
    /// <param name="response">The response from the user information endpoint.</param>
    /// <returns>
    /// A task that returns the formatted user information response.
    /// </returns>
    public Task<ActionResult> FormatResponseAsync(
        UserInfoRequest request,
        Result<UserInfoFoundResponse, OidcError> response)
        => _shared.FormatResponseAsync(request, response);
}
