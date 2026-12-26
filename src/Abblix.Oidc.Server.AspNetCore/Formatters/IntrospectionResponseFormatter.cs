// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Text.Json.Nodes;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Endpoints.Introspection.Interfaces;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.ResponseObject;
using Abblix.Oidc.Server.Model;
using Abblix.Utils;
using Microsoft.AspNetCore.Http;

namespace Abblix.Oidc.Server.AspNetCore.Formatters;

/// <summary>
/// Provides a response formatter for introspection responses, returning either a plain JSON document (RFC 7662) or,
/// when the caller requests it via <c>Accept: application/token-introspection+jwt</c>, a signed/encrypted JWT
/// (RFC 9701); a caller that authenticated with nothing is answered with the HTTP 400 RFC 9701 section 5 has.
/// </summary>
/// <typeparam name="TResult">The transport's result type: an MVC action result or a Minimal API result.</typeparam>
/// <param name="results">Creates the results of the transport.</param>
/// <param name="tenantAccessor">Names the tenant the request is served at.</param>
/// <param name="jwtBuilder">Builds the RFC 9701 JWT.</param>
/// <param name="httpContextAccessor">Provides the current request so the formatter can honor the <c>Accept</c>
/// header negotiation defined by RFC 9701 section 4.</param>
internal sealed class IntrospectionResponseFormatter<TResult>(
    IResultFactory<TResult> results,
    ITenantAccessor tenantAccessor,
    IIntrospectionResponseJwtBuilder jwtBuilder,
    IHttpContextAccessor httpContextAccessor)
    : IIntrospectionResponseFormatter<TResult>
    where TResult : class
{
    /// <summary>
    /// Formats an introspection response asynchronously.
    /// </summary>
    /// <param name="request">The introspection request.</param>
    /// <param name="response">The introspection response model.</param>
    /// <returns>
    /// A <see cref="Task"/> representing the asynchronous operation, with the formatted response as an <typeparamref name="TResult"/>.
    /// </returns>
    public Task<TResult> FormatResponseAsync(IntrospectionRequest request, Result<IntrospectionSuccess, OidcError> response)
    {
        return response.MatchAsync(
            onSuccess: FormatSuccessAsync,
            onFailure: error => Task.FromResult(FormatFailure(error)));
    }

    private TResult FormatFailure(OidcError error) => error switch
    {
        // RFC 9701 section 5: "return an HTTP status code 400", without the Basic challenge of a failed credential
        UnauthenticatedCallerError => results.Error(error, StatusCodes.Status400BadRequest),

        // RFC 9110 section 15.5.7: the JWT the Accept header names is a representation this server cannot produce
        NotAcceptableError => results.Error(error, StatusCodes.Status406NotAcceptable),

        _ => results.Format(error, StatusCodes.Status401Unauthorized, tenantAccessor.CurrentTenant().IssuerAsWritten()),
    };

    private async Task<TResult> FormatSuccessAsync(IntrospectionSuccess success)
    {
        var introspectionResponse = success.Claims ?? new JsonObject();

        // RFC 7662 section 2.2: active is a JSON boolean. The string "false" is truthy to lenient readers, so a
        // revoked token would pass as active.
        introspectionResponse.SetProperty(IntrospectionSuccess.Parameters.Active, JsonValue.Create(success.Active));

        // RFC 9701 section 4: the caller requests a JWT response with the Accept header; otherwise the plain RFC 7662
        // JSON document is returned
        var representation = IntrospectionRepresentation.Negotiate(AcceptedMediaTypes());
        if (!representation.Jwt)
        {
            return results.Json(introspectionResponse);
        }

        var jwt = await jwtBuilder.BuildAsync(tenantAccessor.CurrentTenant(), success.ClientInfo, introspectionResponse);
        return jwt.Match(
            onSuccess: content => results.Content(content, MediaTypes.TokenIntrospectionJwt),
            onFailure: error => FormatJwtFailure(error, representation, introspectionResponse));
    }

    /// <summary>
    /// The answer where the JWT cannot be produced: where no signing key produces it, the JSON document if the caller
    /// accepts it too (RFC 9110 content negotiation) and the refusal otherwise; where the client cannot be encrypted
    /// to, the refusal.
    /// </summary>
    private TResult FormatJwtFailure(
        OidcError error,
        IntrospectionRepresentation representation,
        JsonObject introspectionResponse)
    {
        if (error is not NotAcceptableError)
        {
            // The JWT was refused for this client, not the representation: RFC 6749 section 5.2 answers it with 400,
            // and the plain document is not sent in its place, as the client registered the JWT encrypted
            return results.Format(error, StatusCodes.Status400BadRequest, tenantAccessor.CurrentTenant().IssuerAsWritten());
        }

        if (representation.JsonAcceptable)
            return results.Json(introspectionResponse);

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
