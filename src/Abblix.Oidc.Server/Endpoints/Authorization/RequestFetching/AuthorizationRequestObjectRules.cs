// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Jwt;
using Abblix.Oidc.Server.Features.Tokens.Validation;
using Abblix.Oidc.Server.Model;

namespace Abblix.Oidc.Server.Endpoints.Authorization.RequestFetching;

/// <summary>
/// What an authorization request asks of its validated request object.
/// </summary>
internal static class AuthorizationRequestObjectRules
{
    /// <summary>
    /// RFC 9101 section 4: ""request" and "request_uri" parameters MUST NOT be included in Request Objects", and
    /// section 7 has "invalid_request_object The request parameter contains an invalid Request Object". Refused for
    /// an object by value and for one fetched from a request_uri alike. The pushed authorization request endpoint
    /// reads its object by these rules too, since RFC 9126 section 2.1 step 3 has the server "Validate the pushed
    /// request as it would an authorization request sent to the authorization endpoint" and section 3 has "The rules
    /// for processing, signing, and encryption of the Request Object as defined in JAR [RFC9101] apply".
    /// </summary>
    private static readonly string[] ForbiddenMembers =
    [
        AuthorizationRequest.Parameters.Request,
        AuthorizationRequest.Parameters.RequestUri,
    ];

    /// <summary>
    /// Why the object is refused, or null.
    /// </summary>
    /// <param name="request">The request the object came with.</param>
    /// <param name="requestObject">The validated request object.</param>
    public static string? WhyRefused(AuthorizationRequest request, JsonWebToken requestObject)
        => IncludedForbiddenMember(requestObject) ?? NamedNoClient(request, requestObject);

    /// <summary>
    /// Judged on the members the object carries rather than on the bound model, which cannot tell one included with a
    /// null value, and whose merge carries an outer parameter of the same name the object lacks.
    /// </summary>
    private static string? IncludedForbiddenMember(JsonWebToken requestObject)
        => ForbiddenMembers.FirstOrDefault(requestObject.Payload.Json.ContainsKey) is { } included
            ? $"The request object must not include the {included} parameter"
            : null;

    /// <summary>
    /// A signed object must name its client: RFC 9101 section 6.3, "The client ID values in the "client_id" request
    /// parameter and in the Request Object "client_id" claim MUST be identical", and section 4 has the object contain
    /// every parameter but "request" and "request_uri". An unsecured one may leave it out: RFC 9101 section 5 admits
    /// only "JWS signed" objects, and OpenID Connect Core 1.0 section 6.1, which admits an unsecured one, has the
    /// client_id outside "match those in the Request Object, if present".
    /// </summary>
    /// <remarks>
    /// A pushed object is held to it either way. RFC 9126 section 3 step 3: "reject the request if the authenticated
    /// "client_id" does not match the "client_id" claim in the Request Object".
    /// </remarks>
    private static string? NamedNoClient(AuthorizationRequest request, JsonWebToken requestObject)
        => requestObject.Payload.Json[AuthorizationRequest.Parameters.ClientId] is null &&
           (request.IsBeingPushed || !UnsecuredToken.Is(requestObject))
            ? $"The request object must include the {AuthorizationRequest.Parameters.ClientId} parameter"
            : null;
}
