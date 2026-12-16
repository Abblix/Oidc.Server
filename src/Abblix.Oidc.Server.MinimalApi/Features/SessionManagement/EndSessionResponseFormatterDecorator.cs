// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.AspNetCore;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Endpoints.EndSession.Interfaces;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.SessionManagement;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.AspNetCore.Formatters;
using Abblix.Utils;
using Microsoft.AspNetCore.Http;
using EndSessionRequest = Abblix.Oidc.Server.Model.EndSessionRequest;

namespace Abblix.Oidc.Server.MinimalApi.Features.SessionManagement;

/// <summary>
/// Decorates <see cref="IEndSessionResponseFormatter{IResult}"/> to delete the session-management cookie when a logout ended
/// the session and the deployment serves that cookie, so the browser's logged-in state is cleared with it.
/// </summary>
/// <param name="inner">The End Session response formatter decorated.</param>
/// <param name="sessionManagementService">Supplies the session-management cookie.</param>
/// <param name="tenantAccessor">Names the tenant whose session cookie is cleared.</param>
public class EndSessionResponseFormatterDecorator(
    IEndSessionResponseFormatter<IResult> inner,
    ISessionManagementService sessionManagementService,
    ITenantAccessor tenantAccessor) : IEndSessionResponseFormatter<IResult>
{
    /// <inheritdoc />
    public async Task<IResult> FormatResponseAsync(
        EndSessionRequest request, Result<IEndSessionResponse, OidcError> response)
    {
        var result = await inner.FormatResponseAsync(request, response);

        // Only where the session actually ended: clients read this cookie to tell whether someone is signed in, and an
        // unanswered logout question leaves the session live.
        if (sessionManagementService.Enabled && response.TryGetSuccess(out var succeeded) && succeeded is EndSessionSuccess)
        {
            // Written only to be removed, so it is given no expiry
            var cookie = sessionManagementService.GetSessionCookie(tenantAccessor.CurrentTenant(), SessionPersistence.BrowserSession);
            result = result.WithDeleteCookie(cookie.Name, cookie.Options.ConvertOptions());
        }

        return result;
    }
}
