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
using Abblix.Oidc.Server.Endpoints.EndSession.Interfaces;
using Abblix.Oidc.Server.Features.LogoutNotification;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Utils;
using Microsoft.AspNetCore.Http;
using EndSessionRequest = Abblix.Oidc.Server.Model.EndSessionRequest;

namespace Abblix.Oidc.Server.MinimalApi.Formatters;

/// <summary>
/// Formats end-session results as <see cref="IResult"/>: a front-channel-logout HTML page (with a per-response CSP
/// nonce), a post-logout redirect, an empty 204, a redirect to the confirmation page, or the JSON OAuth error.
/// </summary>
/// <param name="frontChannelLogoutService">Builds the front-channel logout HTML response.</param>
/// <param name="tenantAccessor">Supplies the tenant whose confirmation page asks the end user.</param>
/// <param name="httpContextAccessor">Supplies the request a relative confirmation page is resolved against.</param>
public class EndSessionResponseFormatter(
    IFrontChannelLogoutService frontChannelLogoutService,
    ITenantAccessor tenantAccessor,
    IHttpContextAccessor httpContextAccessor) : IEndSessionResponseFormatter<IResult>
{
    private readonly EndSessionResponseFormatter<IResult> _shared = new(
        HttpResultFactory.Instance,
        frontChannelLogoutService,
        tenantAccessor,
        httpContextAccessor.ResolveInteractionUri);

    /// <inheritdoc />
    public Task<IResult> FormatResponseAsync(EndSessionRequest request, Result<IEndSessionResponse, OidcError> response)
        => _shared.FormatResponseAsync(request, response);
}
