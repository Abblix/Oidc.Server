// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net.Mime;
using Abblix.Oidc.Server.Common.Exceptions;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Endpoints.EndSession.Interfaces;
using Abblix.Oidc.Server.Features.LogoutNotification;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Model;
using Abblix.Utils;
using Microsoft.AspNetCore.Http;
using Microsoft.Net.Http.Headers;

namespace Abblix.Oidc.Server.AspNetCore.Formatters;

/// <summary>
/// Provides a response formatter for end-session requests, which is part of the OpenID Connect protocol.
/// </summary>
/// <typeparam name="TResult">The transport's result type: an MVC action result or a Minimal API result.</typeparam>
/// <param name="results">Creates the results of the transport.</param>
/// <param name="frontChannelLogoutService">Service for generating front-channel logout HTML responses.</param>
/// <param name="tenantAccessor">Supplies the tenant whose confirmation page asks the end user.</param>
/// <param name="resolvePage">Resolves a relative confirmation page to an absolute address.</param>
internal sealed class EndSessionResponseFormatter<TResult>(
    IResultFactory<TResult> results,
    IFrontChannelLogoutService frontChannelLogoutService,
    ITenantAccessor tenantAccessor,
    Func<Uri, Uri> resolvePage)
    : IEndSessionResponseFormatter<TResult>
    where TResult : class
{
    /// <summary>
    /// Formats an end-session response asynchronously based on the provided response model.
    /// </summary>
    /// <param name="request">The end-session request.</param>
    /// <param name="response">The end-session response model.</param>
    /// <returns>
    /// A <see cref="Task"/> representing the asynchronous operation, with the formatted response as an <typeparamref name="TResult"/>.
    /// </returns>
    public Task<TResult> FormatResponseAsync(EndSessionRequest request, Result<IEndSessionResponse, OidcError> response)
        => Task.FromResult(response.Match(
            onSuccess: success => FormatResponse(request, success),
            onFailure: error => results.Error(error, StatusCodes.Status400BadRequest)));

    private TResult FormatResponse(EndSessionRequest request, IEndSessionResponse response) => response switch
    {
        EndSessionSuccess success => FormatSuccessResponse(success),
        ConfirmationRequired confirmation => AskTheEndUser(request, confirmation),
        _ => throw new UnexpectedTypeException(nameof(response), response.GetType()),
    };

    /// <summary>
    /// Sends the user agent to the tenant's confirmation page, the way the authorization endpoint sends it to the
    /// login page.
    /// </summary>
    /// <remarks>
    /// A tenant with no such page gets the status and error code a request lacking the answer has always been given,
    /// with the value a page of the host's own needs in order to ask for one.
    /// </remarks>
    private TResult AskTheEndUser(EndSessionRequest request, ConfirmationRequired confirmation)
    {
        if (tenantAccessor.CurrentTenant().LogoutConfirmationUri is not { } page)
        {
            return results.Object(
                new ConfirmationRequiredResponse(
                    ErrorCodes.ConfirmationRequired,
                    "The request requires to be confirmed by user",
                    confirmation.Confirmation),
                StatusCodes.Status400BadRequest);
        }

        return results.WithHeader(
            results.SeeOther(LogoutConfirmationPage.Address(resolvePage(page), request, confirmation.Confirmation)),
            ReferrerPolicy.HeaderName, ReferrerPolicy.NoReferrer);
    }

    private TResult FormatSuccessResponse(EndSessionSuccess success)
    {
        if (success.FrontChannelLogoutRequestUris.Count > 0)
        {
            var response = frontChannelLogoutService.GetFrontChannelLogoutResponse(
                success.PostLogoutRedirectUri,
                success.FrontChannelLogoutRequestUris);

            return results.WithHeader(
                results.WithHeader(
                    results.Content(response.HtmlContent, MediaTypeNames.Text.Html),
                    HeaderNames.ContentSecurityPolicy,
                    FrontChannelLogoutPage.ContentSecurityPolicy(response)),
                HeaderNames.XFrameOptions, AntiFramingHeaders.XFrameOptions);
        }

        if (success.PostLogoutRedirectUri != null)
        {
            return results.Redirect(success.PostLogoutRedirectUri.ToAsciiString());
        }

        return results.Empty(StatusCodes.Status204NoContent);
    }
}
