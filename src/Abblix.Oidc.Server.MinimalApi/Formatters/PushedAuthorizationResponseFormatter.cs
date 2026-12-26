// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.AspNetCore.Formatters;
using Abblix.Oidc.Server.Endpoints.Authorization.Interfaces;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Microsoft.AspNetCore.Http;
using AuthorizationRequest = Abblix.Oidc.Server.Model.AuthorizationRequest;

namespace Abblix.Oidc.Server.MinimalApi.Formatters;

/// <summary>
/// Formats pushed authorization request results as <see cref="IResult"/>. PAR is a server-to-server endpoint
/// (RFC 9126): responses are always JSON and errors never redirect.
/// </summary>
/// <param name="tenantAccessor">Names the tenant the request is served at.</param>
public class PushedAuthorizationResponseFormatter(ITenantAccessor tenantAccessor) : IPushedAuthorizationResponseFormatter<IResult>
{
    private readonly PushedAuthorizationResponseFormatter<IResult> _shared = new(
        HttpResultFactory.Instance,
        tenantAccessor);

    /// <inheritdoc />
    public Task<IResult> FormatResponseAsync(AuthorizationRequest request, AuthorizationResponse response)
        => _shared.FormatResponseAsync(request, response);
}
