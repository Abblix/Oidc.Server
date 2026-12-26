// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.AspNetCore.Formatters;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Endpoints.EndSession.Interfaces;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.SessionManagement;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Model;
using Abblix.Utils;

namespace Abblix.Oidc.Server.AspNetCore.SessionManagement;

/// <summary>
/// A decorator class that adds session management functionality to the End Session response formatting process.
/// </summary>
/// <typeparam name="TResult">The transport's result type: an MVC action result or a Minimal API result.</typeparam>
/// <param name="results">Creates the results of the transport.</param>
/// <param name="inner">The inner End Session response formatter.</param>
/// <param name="sessionManagementService">The service responsible for session management.</param>
/// <param name="tenantAccessor">Names the tenant whose session cookie is cleared.</param>
internal sealed class EndSessionResponseFormatterDecorator<TResult>(
    IResultFactory<TResult> results,
    IEndSessionResponseFormatter<TResult> inner,
    ISessionManagementService sessionManagementService,
    ITenantAccessor tenantAccessor)
    : IEndSessionResponseFormatter<TResult>
    where TResult : class
{
    /// <summary>
    /// Formats an End Session response, clearing the session-management cookie when the logout ended the session
    /// and the deployment serves that cookie.
    /// </summary>
    /// <param name="request">The End Session request.</param>
    /// <param name="response">The End Session response to be formatted.</param>
    /// <returns>
    /// A <see cref="Task{TResult}"/> representing the asynchronous operation. The task result contains
    /// the formatted result, with additional session management actions if enabled.
    /// </returns>
    public async Task<TResult> FormatResponseAsync(EndSessionRequest request, Result<IEndSessionResponse, OidcError> response)
    {
        var result = await inner.FormatResponseAsync(request, response);

        // Only where the session actually ended: clients read this cookie to tell whether someone is signed in, and an
        // unanswered logout question leaves the session live.
        if (sessionManagementService.Enabled && response.TryGetSuccess(out var succeeded) && succeeded is EndSessionSuccess)
        {
            // Written only to be removed, so it is given no expiry
            var cookie = sessionManagementService.GetSessionCookie(tenantAccessor.CurrentTenant(), SessionPersistence.BrowserSession);
            result = results.WithDeleteCookie(result, cookie.Name, cookie.Options.ConvertOptions());
        }

        return result;
    }
}
