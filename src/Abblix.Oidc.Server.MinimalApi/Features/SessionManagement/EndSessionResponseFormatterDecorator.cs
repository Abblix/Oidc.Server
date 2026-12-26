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
using Abblix.Oidc.Server.MinimalApi.Formatters;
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
    private readonly EndSessionResponseFormatterDecorator<IResult> _shared = new(
        HttpResultFactory.Instance,
        inner,
        sessionManagementService,
        tenantAccessor);

    /// <inheritdoc />
    public Task<IResult> FormatResponseAsync(
        EndSessionRequest request, Result<IEndSessionResponse, OidcError> response)
        => _shared.FormatResponseAsync(request, response);
}
