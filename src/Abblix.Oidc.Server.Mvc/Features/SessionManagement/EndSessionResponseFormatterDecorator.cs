// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.AspNetCore.Formatters;
using Abblix.Oidc.Server.AspNetCore.SessionManagement;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Endpoints.EndSession.Interfaces;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.SessionManagement;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.Mvc.ActionResults;
using Abblix.Utils;
using Microsoft.AspNetCore.Mvc;

namespace Abblix.Oidc.Server.Mvc.Features.SessionManagement;

/// <summary>
/// A decorator class that adds session management functionality to the End Session response formatting process.
/// </summary>
/// <param name="inner">The inner End Session response formatter.</param>
/// <param name="sessionManagementService">The service responsible for session management.</param>
/// <param name="tenantAccessor">Names the tenant whose session cookie is cleared.</param>
public class EndSessionResponseFormatterDecorator(
    IEndSessionResponseFormatter<ActionResult> inner,
    ISessionManagementService sessionManagementService,
    ITenantAccessor tenantAccessor): IEndSessionResponseFormatter<ActionResult>
{
    private readonly EndSessionResponseFormatterDecorator<ActionResult> _shared = new(
        ActionResultFactory.Instance,
        inner,
        sessionManagementService,
        tenantAccessor);

    /// <summary>
    /// Formats an End Session response, clearing the session-management cookie when the logout ended the session
    /// and the deployment serves that cookie.
    /// </summary>
    /// <param name="request">The End Session request.</param>
    /// <param name="response">The End Session response to be formatted.</param>
    /// <returns>
    /// A <see cref="Task{TResult}"/> representing the asynchronous operation. The task result contains
    /// the formatted ActionResult, with additional session management actions if enabled.
    /// </returns>
    public Task<ActionResult> FormatResponseAsync(EndSessionRequest request, Result<IEndSessionResponse, OidcError> response)
        => _shared.FormatResponseAsync(request, response);
}
