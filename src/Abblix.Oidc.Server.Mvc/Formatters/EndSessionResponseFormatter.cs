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
using Abblix.Oidc.Server.Features.LogoutNotification;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.Mvc.ActionResults;
using Abblix.Utils;
using Microsoft.AspNetCore.Mvc;

namespace Abblix.Oidc.Server.Mvc.Formatters;

/// <summary>
/// Provides a response formatter for end-session requests, which is part of the OpenID Connect protocol.
/// </summary>
/// <param name="frontChannelLogoutService">Service for generating front-channel logout HTML responses.</param>
/// <param name="tenantAccessor">Supplies the tenant whose confirmation page asks the end user.</param>
/// <param name="uriResolver">Resolves a relative confirmation page to an absolute address.</param>
public class EndSessionResponseFormatter(
    IFrontChannelLogoutService frontChannelLogoutService,
    ITenantAccessor tenantAccessor,
    IUriResolver uriResolver) : IEndSessionResponseFormatter<ActionResult>
{
    private readonly EndSessionResponseFormatter<ActionResult> _shared = new(
        ActionResultFactory.Instance,
        frontChannelLogoutService,
        tenantAccessor,
        uriResolver.ResolvePage);

    /// <summary>
    /// Formats an end-session response asynchronously based on the provided response model.
    /// </summary>
    /// <param name="request">The end-session request.</param>
    /// <param name="response">The end-session response model.</param>
    /// <returns>
    /// A <see cref="Task"/> representing the asynchronous operation, with the formatted response as an <see cref="ActionResult"/>.
    /// </returns>
    public Task<ActionResult> FormatResponseAsync(EndSessionRequest request, Result<IEndSessionResponse, OidcError> response)
        => _shared.FormatResponseAsync(request, response);
}
