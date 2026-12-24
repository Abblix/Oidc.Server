// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Text.Json.Nodes;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Introspection.Interfaces;
using Abblix.Oidc.Server.Features.Issuer;
using Abblix.Oidc.Server.Features.Tokens.Formatters;
using Abblix.Utils;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;
using IntrospectionRequest = Abblix.Oidc.Server.Model.IntrospectionRequest;

using Abblix.Oidc.Server.MinimalApi.Formatters.Interfaces;

namespace Abblix.Oidc.Server.MinimalApi.Formatters;

/// <summary>
/// Formats introspection results as <see cref="IResult"/>: a plain RFC 7662 JSON document, or, when the client
/// registered <c>introspection_signed_response_alg</c> or <c>introspection_encrypted_response_alg</c> and requests it
/// via <c>Accept: application/token-introspection+jwt</c>, a signed/encrypted JWT (RFC 9701); the OAuth error otherwise.
/// </summary>
public class IntrospectionResponseFormatter(
    IIssuerProvider issuerProvider,
    IClientJwtFormatter clientJwtFormatter,
    TimeProvider clock,
    IOptionsSnapshot<OidcOptions> options,
    IHttpContextAccessor httpContextAccessor) : IIntrospectionResponseFormatter
{
    /// <inheritdoc />
    public Task<IResult> FormatResponseAsync(IntrospectionRequest request, Result<IntrospectionSuccess, OidcError> response)
        => response.MatchAsync(
            onSuccess: FormatSuccessAsync,
            onFailure: error => Task.FromResult(
                error.Format(StatusCodes.Status401Unauthorized, issuerProvider.GetIssuer())));

    private async Task<IResult> FormatSuccessAsync(IntrospectionSuccess success)
    {
        var introspectionResponse = success.Claims ?? new JsonObject();

        // RFC 7662 §2.2: active is the only REQUIRED member and is a JSON boolean.
        introspectionResponse.SetProperty(IntrospectionSuccess.Parameters.Active, JsonValue.Create(success.Active));

        var clientInfo = success.ClientInfo;

        // RFC 9701 section 4: a JWT response is returned only when the client registered an algorithm for it AND
        // requested the JWT media type via Accept; otherwise the plain RFC 7662 JSON document is returned.
        if (clientInfo is
            {
                IntrospectionSignedResponseAlgorithm: SigningAlgorithms.None,
                IntrospectionEncryptedResponseAlgorithm: null,
            } || !AcceptsTokenIntrospectionJwt())
            return Results.Json(introspectionResponse);

        var jwt = await clientJwtFormatter.FormatIntrospectionAsync(
            clientInfo, introspectionResponse, issuerProvider.GetIssuer(), clock.GetUtcNow(), options.Value);

        return jwt.Match(
            onSuccess: content => Results.Content(content, MediaTypes.TokenIntrospectionJwt),
            onFailure: error => error.Format(StatusCodes.Status400BadRequest, issuerProvider.GetIssuer()));
    }

    private bool AcceptsTokenIntrospectionJwt()
    {
        var request = httpContextAccessor.HttpContext?.Request;
        if (request == null)
            return false;

        return request.GetTypedHeaders().Accept.Any(
            mediaType => mediaType.MediaType.HasValue &&
                         string.Equals(
                             mediaType.MediaType.Value,
                             MediaTypes.TokenIntrospectionJwt,
                             StringComparison.OrdinalIgnoreCase));
    }
}
