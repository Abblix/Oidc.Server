// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.AspNetCore.Formatters;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Model;
using Abblix.Utils;
using Microsoft.AspNetCore.Http;

namespace Abblix.Oidc.Server.MinimalApi.Formatters;

/// <summary>
/// Formats CIBA backchannel authentication results as <see cref="IResult"/>: a JSON success response, a 401 with a
/// <c>WWW-Authenticate</c> challenge matching the client's scheme, a 403, or the token endpoint's error response.
/// </summary>
/// <param name="tenantAccessor">Names the tenant the request is served at.</param>
public class BackChannelAuthenticationResponseFormatter(ITenantAccessor tenantAccessor)
    : IBackChannelAuthenticationResponseFormatter<IResult>
{
    private readonly BackChannelAuthenticationResponseFormatter<IResult> _shared = new(
        HttpResultFactory.Instance,
        tenantAccessor);

    /// <inheritdoc />
    public Task<IResult> FormatResponseAsync(
        BackChannelAuthenticationRequest request,
        ClientRequest clientRequest,
        Result<BackChannelAuthenticationSuccess, OidcError> response)
        => _shared.FormatResponseAsync(request, clientRequest, response);
}
