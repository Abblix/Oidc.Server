// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.AspNetCore.Formatters;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Endpoints.Introspection.Interfaces;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.ResponseObject;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.Mvc.ActionResults;
using Abblix.Utils;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;

namespace Abblix.Oidc.Server.Mvc.Formatters;

/// <summary>
/// Provides a response formatter for introspection responses, returning either a plain JSON document (RFC 7662) or,
/// when the caller requests it via <c>Accept: application/token-introspection+jwt</c>, a signed/encrypted JWT
/// (RFC 9701); a caller that authenticated with nothing is answered with the HTTP 400 RFC 9701 section 5 has.
/// </summary>
/// <param name="tenantAccessor">Names the tenant the request is served at.</param>
/// <param name="jwtBuilder">Builds the RFC 9701 JWT.</param>
/// <param name="httpContextAccessor">Provides the current request so the formatter can honor the <c>Accept</c>
/// header negotiation defined by RFC 9701 section 4.</param>
public class IntrospectionResponseFormatter(
    ITenantAccessor tenantAccessor,
    IIntrospectionResponseJwtBuilder jwtBuilder,
    IHttpContextAccessor httpContextAccessor) : IIntrospectionResponseFormatter<ActionResult>
{
    private readonly IntrospectionResponseFormatter<ActionResult> _shared = new(
        ActionResultFactory.Instance,
        tenantAccessor,
        jwtBuilder,
        httpContextAccessor);

    /// <summary>
    /// Formats an introspection response asynchronously.
    /// </summary>
    /// <param name="request">The introspection request.</param>
    /// <param name="response">The introspection response model.</param>
    /// <returns>
    /// A <see cref="Task"/> representing the asynchronous operation, with the formatted response as an <see cref="ActionResult"/>.
    /// </returns>
    public Task<ActionResult> FormatResponseAsync(IntrospectionRequest request, Result<IntrospectionSuccess, OidcError> response)
        => _shared.FormatResponseAsync(request, response);
}
