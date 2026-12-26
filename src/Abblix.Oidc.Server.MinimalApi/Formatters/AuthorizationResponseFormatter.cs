// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.AspNetCore;
using Abblix.Oidc.Server.AspNetCore.Formatters;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Endpoints.Authorization.Interfaces;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.SessionManagement;
using Abblix.Oidc.Server.Features.Storages;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;
using CoreModel = Abblix.Oidc.Server.Model;

namespace Abblix.Oidc.Server.MinimalApi.Formatters;

/// <summary>
/// Maps an encoded authorization response onto the wire DTO and delivers it as an <see cref="IResult"/>: a redirect
/// (query/fragment), a form_post page, an interaction-page redirect, or a no-redirect error. Protocol-level decisions
/// (parameter assembly, iss/scope gating, JARM packing) are made upstream by the core encoder.
/// </summary>
public class AuthorizationResponseFormatter(
    IOptions<OidcOptions> options,
    ITenantAccessor tenantAccessor,
    IAuthorizationRequestStorage authorizationRequestStorage,
    ISessionManagementService sessionManagementService,
    IParametersProvider parametersProvider,
    IHttpContextAccessor httpContextAccessor) : IAuthorizationResponseFormatter<IResult>
{
    private readonly AuthorizationResponseFormatter<IResult> _shared = new(
        HttpResultFactory.Instance,
        options,
        tenantAccessor,
        authorizationRequestStorage,
        sessionManagementService,
        httpContextAccessor.ResolveInteractionUri,
        parametersProvider);

    /// <inheritdoc />
    public Task<IResult> FormatResponseAsync(CoreModel.AuthorizationRequest request, AuthorizationResponse response)
        => _shared.FormatResponseAsync(request, response);
}
