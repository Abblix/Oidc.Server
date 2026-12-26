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
using Abblix.Utils;
using Microsoft.AspNetCore.Http;
using IntrospectionRequest = Abblix.Oidc.Server.Model.IntrospectionRequest;

namespace Abblix.Oidc.Server.MinimalApi.Formatters;

/// <summary>
/// Formats introspection results as <see cref="IResult"/>: a plain RFC 7662 JSON document, or, when the caller
/// requests it via <c>Accept: application/token-introspection+jwt</c>, a signed/encrypted JWT (RFC 9701); the OAuth
/// error otherwise, with the HTTP 400 RFC 9701 section 5 has for a caller that authenticated with nothing.
/// </summary>
/// <param name="tenantAccessor">Names the tenant the request is served at.</param>
/// <param name="jwtBuilder">Builds the RFC 9701 JWT.</param>
/// <param name="httpContextAccessor">Provides the current request so the formatter can honor the <c>Accept</c>
/// header negotiation defined by RFC 9701 section 4.</param>
public class IntrospectionResponseFormatter(
    ITenantAccessor tenantAccessor,
    IIntrospectionResponseJwtBuilder jwtBuilder,
    IHttpContextAccessor httpContextAccessor) : IIntrospectionResponseFormatter<IResult>
{
    private readonly IntrospectionResponseFormatter<IResult> _shared = new(
        HttpResultFactory.Instance,
        tenantAccessor,
        jwtBuilder,
        httpContextAccessor);

    /// <inheritdoc />
    public Task<IResult> FormatResponseAsync(IntrospectionRequest request, Result<IntrospectionSuccess, OidcError> response)
        => _shared.FormatResponseAsync(request, response);
}
