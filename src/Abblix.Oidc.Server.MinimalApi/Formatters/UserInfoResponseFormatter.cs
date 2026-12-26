// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.AspNetCore.Formatters;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Endpoints.UserInfo.Interfaces;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.Tokens.Formatters;
using Abblix.Utils;
using Microsoft.AspNetCore.Http;
using UserInfoRequest = Abblix.Oidc.Server.Model.UserInfoRequest;

namespace Abblix.Oidc.Server.MinimalApi.Formatters;

/// <summary>
/// Formats UserInfo results as <see cref="IResult"/>: the plain claims JSON, or, when the client registered a
/// <c>userinfo_signed_response_alg</c>, a signed (and optionally encrypted) JWT carrying the same claims (OpenID
/// Connect Core 5.3.2). On failure it returns the RFC 6750 / RFC 9449 section 7.1 challenge response that advertises both the
/// DPoP and Bearer schemes.
/// </summary>
/// <param name="clock">Stamps the issue time of a UserInfo JWT.</param>
/// <param name="clientJwtFormatter">Signs and encrypts a UserInfo JWT for its client.</param>
/// <param name="tenantAccessor">Names the tenant the request is served at.</param>
/// <param name="interactionIds">Decides the <c>x-fapi-interaction-id</c> the response carries.</param>
public class UserInfoResponseFormatter(
    TimeProvider clock,
    IClientJwtFormatter clientJwtFormatter,
    ITenantAccessor tenantAccessor,
    IFapiInteractionIdResolver interactionIds) : IUserInfoResponseFormatter<IResult>
{
    private readonly UserInfoResponseFormatter<IResult> _shared = new(
        HttpResultFactory.Instance,
        clock,
        clientJwtFormatter,
        tenantAccessor,
        interactionIds);

    /// <inheritdoc />
    public Task<IResult> FormatResponseAsync(
        UserInfoRequest request,
        Result<UserInfoFoundResponse, OidcError> response)
        => _shared.FormatResponseAsync(request, response);
}
