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
using Abblix.Oidc.Server.Features.ResponseObject;
using Abblix.Oidc.Server.Features.Tokens.Formatters;
using Abblix.Oidc.Server.Model;
using Abblix.Utils;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;
using IntrospectionRequest = Abblix.Oidc.Server.Model.IntrospectionRequest;

using Abblix.Oidc.Server.MinimalApi.Formatters.Interfaces;

namespace Abblix.Oidc.Server.MinimalApi.Formatters;

/// <summary>
/// Formats introspection results as <see cref="IResult"/>: a plain RFC 7662 JSON document, or, when the caller
/// requests it via <c>Accept: application/token-introspection+jwt</c>, a signed/encrypted JWT (RFC 9701); the OAuth
/// error otherwise.
/// </summary>
/// <param name="issuerProvider">Supplies the issuer identifier for error responses and the JWT <c>iss</c> claim.</param>
/// <param name="clientJwtFormatter">Signs and optionally encrypts the JWT introspection response.</param>
/// <param name="clock">Supplies the current time for the JWT <c>iat</c> claim.</param>
/// <param name="options">Not read: the specification names the default of every algorithm of the JWT.</param>
/// <param name="httpContextAccessor">Provides the current request so the formatter can honor the <c>Accept</c>
/// header negotiation defined by RFC 9701 section 4.</param>
/// <param name="jwtBuilder">Builds the RFC 9701 JWT. Without it the library's own builder does, over
/// <paramref name="clientJwtFormatter"/>.</param>
public class IntrospectionResponseFormatter(
    IIssuerProvider issuerProvider,
    IClientJwtFormatter clientJwtFormatter,
    TimeProvider clock,
#pragma warning disable CS9113 // Kept for a host that constructs or derives from this formatter
    IOptionsSnapshot<OidcOptions> options,
#pragma warning restore CS9113
    IHttpContextAccessor httpContextAccessor,
    IIntrospectionResponseJwtBuilder? jwtBuilder = null) : IIntrospectionResponseFormatter
{
    private readonly IIntrospectionResponseJwtBuilder _jwtBuilder =
        jwtBuilder ?? new IntrospectionResponseJwtBuilder(clientJwtFormatter, clock, issuerProvider);

    /// <inheritdoc />
    public Task<IResult> FormatResponseAsync(IntrospectionRequest request, Result<IntrospectionSuccess, OidcError> response)
        => response.MatchAsync(
            onSuccess: FormatSuccessAsync,
            onFailure: error => Task.FromResult(FormatFailure(error)));

    private IResult FormatFailure(OidcError error) => error switch
    {
        // RFC 9110 section 15.5.7: the JWT the Accept header names is a representation this server cannot produce
        NotAcceptableError => Results.Json(
            new ErrorResponse(error.Error, error.ErrorDescription), statusCode: StatusCodes.Status406NotAcceptable),

        _ => error.Format(StatusCodes.Status401Unauthorized, issuerProvider.GetIssuer()),
    };

    private async Task<IResult> FormatSuccessAsync(IntrospectionSuccess success)
    {
        var introspectionResponse = success.Claims ?? new JsonObject();

        // RFC 7662 section 2.2: active is the only REQUIRED member and is a JSON boolean.
        introspectionResponse.SetProperty(IntrospectionSuccess.Parameters.Active, JsonValue.Create(success.Active));

        // RFC 9701 section 4: the caller requests a JWT response with the Accept header; otherwise the plain RFC 7662
        // JSON document is returned
        var representation = IntrospectionRepresentation.Negotiate(AcceptedMediaTypes());
        if (!representation.Jwt)
            return Results.Json(introspectionResponse);

        var jwt = await _jwtBuilder.BuildAsync(success.ClientInfo, introspectionResponse);
        return jwt.Match(
            onSuccess: content => Results.Content(content, MediaTypes.TokenIntrospectionJwt),
            onFailure: error => FormatJwtFailure(error, representation, introspectionResponse));
    }

    /// <summary>
    /// The answer where the JWT cannot be produced: where no signing key produces it, the JSON document if the caller
    /// accepts it too (RFC 9110 content negotiation) and the refusal otherwise; where the client cannot be encrypted
    /// to, the refusal.
    /// </summary>
    private IResult FormatJwtFailure(
        OidcError error,
        IntrospectionRepresentation representation,
        JsonObject introspectionResponse)
    {
        if (error is not NotAcceptableError)
        {
            // The JWT was refused for this client, not the representation: RFC 6749 section 5.2 answers it with 400,
            // and the plain document is not sent in its place, as the client registered the JWT encrypted
            return error.Format(StatusCodes.Status400BadRequest, issuerProvider.GetIssuer());
        }

        if (representation.JsonAcceptable)
            return Results.Json(introspectionResponse);

        return FormatFailure(error);
    }

    /// <summary>
    /// The media types of the request's <c>Accept</c> header with their qualities, none where it carries none.
    /// </summary>
    private (string MediaType, double? Quality)[] AcceptedMediaTypes()
    {
        var request = httpContextAccessor.HttpContext?.Request;
        if (request == null)
            return [];

        return
        [
            ..from mediaType in request.GetTypedHeaders().Accept
              where mediaType.MediaType.HasValue
              select (mediaType.MediaType.Value!, mediaType.Quality),
        ];
    }
}
