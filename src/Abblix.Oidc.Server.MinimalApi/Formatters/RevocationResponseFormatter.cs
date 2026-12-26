// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.AspNetCore.Formatters;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Endpoints.Revocation.Interfaces;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Utils;
using Microsoft.AspNetCore.Http;
using RevocationRequest = Abblix.Oidc.Server.Model.RevocationRequest;

namespace Abblix.Oidc.Server.MinimalApi.Formatters;

/// <summary>
/// Formats token revocation results as <see cref="IResult"/>: an empty 200 on success, or the RFC-compliant OAuth
/// error on failure.
/// </summary>
/// <param name="tenantAccessor">Names the tenant the request is served at.</param>
public class RevocationResponseFormatter(ITenantAccessor tenantAccessor) : IRevocationResponseFormatter<IResult>
{
    private readonly RevocationResponseFormatter<IResult> _shared = new(HttpResultFactory.Instance, tenantAccessor);

    /// <inheritdoc />
    public Task<IResult> FormatResponseAsync(RevocationRequest request, Result<TokenRevoked, OidcError> response)
        => _shared.FormatResponseAsync(request, response);
}
