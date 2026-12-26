// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.AspNetCore.Formatters;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Utils;
using Microsoft.AspNetCore.Http;
using TokenRequest = Abblix.Oidc.Server.Model.TokenRequest;

namespace Abblix.Oidc.Server.MinimalApi.Formatters;

/// <summary>
/// Formats token endpoint results as <see cref="IResult"/>: a JSON token response on success, or the RFC-compliant
/// OAuth error (status, JSON envelope, WWW-Authenticate challenge, DPoP-Nonce) on failure.
/// </summary>
/// <param name="tenantAccessor">Names the tenant the request is served at.</param>
public class TokenResponseFormatter(ITenantAccessor tenantAccessor) : ITokenResponseFormatter<IResult>
{
    private readonly TokenResponseFormatter<IResult> _shared = new(HttpResultFactory.Instance, tenantAccessor);

    /// <inheritdoc />
    public Task<IResult> FormatResponseAsync(TokenRequest request, Result<TokenIssued, OidcError> response)
        => _shared.FormatResponseAsync(request, response);
}
