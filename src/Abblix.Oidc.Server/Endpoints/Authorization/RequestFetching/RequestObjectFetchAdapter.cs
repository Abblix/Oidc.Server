// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Features.ClientInformation;
using System.Reflection;
using Abblix.Jwt;
using Abblix.Oidc.Server.DeclarativeBinding;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Utils;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Authorization.Interfaces;
using Abblix.Oidc.Server.Endpoints.Authorization.Validation;
using Abblix.Oidc.Server.Features.RequestObject;
using Abblix.Oidc.Server.Features.Tokens.Validation;
using Abblix.Oidc.Server.Model;

namespace Abblix.Oidc.Server.Endpoints.Authorization.RequestFetching;

/// <summary>
/// Adapter class that implements <see cref="IAuthorizationRequestFetcher"/> to delegate the
/// fetching and processing of request objects to an instance of <see cref="IRequestObjectFetcher"/>.
/// </summary>
/// <param name="requestObjectFetcher">The request object fetcher responsible for fetching and processing
/// the JWT request object.</param>
public class RequestObjectFetchAdapter(IRequestObjectFetcher requestObjectFetcher) : IAuthorizationRequestFetcher
{
    /// <summary>
    /// Fetches and processes the authorization request by delegating to the request object fetcher.
    /// The request object JWT is validated and its claims are merged into the authorization request.
    /// Client identification is performed using the request parameter, JWT issuer claim, or JWT client_id claim,
    /// with validation ensuring all present sources match.
    /// </summary>
    /// <param name="tenant">The tenant the request is served at.</param>
    /// <param name="request">The authorization request to be processed.</param>
    /// <param name="clients">The clients the request names, each found once: the answers are fixed for this request.
    /// The client named outside the object is found in them.</param>
    /// <returns>
    /// A task that returns a <see cref="Result{AuthorizationRequest, AuthorizationRequestValidationError}"/>
    /// which either represents a successfully processed request with merged JWT claims or an error indicating
    /// issues with the request object validation (invalid JWT, client identification failure, or claim mismatch).
    /// </returns>
    public async Task<Result<AuthorizationRequest, AuthorizationRequestValidationError>> FetchAsync(
        TenantDefinition tenant,
        AuthorizationRequest request,
        IClientInfoProvider clients)
    {
        // A stored request already had its object applied and carries what the server set since (URN, pages, DPoP
        // key); reapplying would drop that, or refuse an object expired meanwhile.
        if (request.PushedRequestUri is not null)
            return request;

        // RFC 9101 sections 5 and 6.3: the object's client_id must match this one, so the client is known before the
        // object is read; a request naming none is refused before any decryption or key fetch.
        ClientInfo? namedClient = null;
        if (request.Request is not null)
        {
            if (request.ClientId is not { Length: > 0 } clientId)
            {
                return ErrorFactory.ValidationError(
                    ErrorCodes.InvalidRequest,
                    $"The {AuthorizationRequest.Parameters.ClientId} parameter is required beside a request object");
            }

            var found = await clients.FindClientAsync(tenant, clientId);
            if (!found.TryGetSuccess(out namedClient))
                return ErrorFactory.AbsentClient(found.GetFailure());
        }

        // Whether the object may leave its client_id to the one beside it is answered by WhyRefused on the read object,
        // since only its header tells which specification governs it
        var fetchResult = await requestObjectFetcher.FetchAsync(tenant,
            namedClient, request, request.Request, client => client.RequestObjectSigningAlgorithm, ForbiddenMembers,
            WhyRefused);

        // Strict processing (RFC 9101 section 6.3) drops `request`, so the validated object is carried on, or a client
        // required to sign it would be refused.
        return fetchResult
            .Bind(merged => ValidateMergedParameters(request, merged with
            {
                Request = request.Request,
                ResponseMode = ResponseModeOf(request, merged),
            }))
            .MapFailure(error => ErrorFactory.ValidationError(error.Error, error.ErrorDescription));
    }

    /// <summary>
    /// The endpoint's own rule on the validated request object, a Template Method step: the reason it is refused, or
    /// null. At the authorization endpoint a signed object must name its client: RFC 9101 section 6.3, "The client ID
    /// values in the "client_id" request parameter and in the Request Object "client_id" claim MUST be identical", and
    /// section 4 has the object contain every parameter but "request" and "request_uri". An unsecured one may leave it
    /// out: RFC 9101 section 5 admits only "JWS signed" objects, and OpenID Connect Core 1.0 section 6.1, which admits
    /// an unsecured one, has the client_id outside "match those in the Request Object, if present".
    /// </summary>
    /// <param name="requestObject">The validated request object.</param>
    protected virtual string? WhyRefused(JsonWebToken requestObject)
        => !UnsecuredToken.Is(requestObject) && NamesNoClient(requestObject)
            ? NoClientNamed
            : null;

    /// <summary>
    /// Whether the request object carries no client_id claim.
    /// </summary>
    protected static bool NamesNoClient(JsonWebToken requestObject)
        => requestObject.Payload.Json[AuthorizationRequest.Parameters.ClientId] is null;

    /// <summary>
    /// The refusal of a request object that names no client where it must.
    /// </summary>
    protected static readonly string NoClientNamed =
        $"The request object must include the {AuthorizationRequest.Parameters.ClientId} parameter";

    /// <summary>
    /// RFC 9101 section 4: ""request" and "request_uri" parameters MUST NOT be included in Request Objects", and
    /// section 7 has "invalid_request_object The request parameter contains an invalid Request Object". Refused for
    /// an object by value and for one fetched from a request_uri alike. The pushed authorization request endpoint
    /// reads its object through this adapter too, since RFC 9126 section 2.1 step 3 has the server "Validate the pushed
    /// request as it would an authorization request sent to the authorization endpoint" and section 3 has "The rules
    /// for processing, signing, and encryption of the Request Object as defined in JAR [RFC9101] apply".
    /// </summary>
    private static readonly string[] ForbiddenMembers =
    [
        AuthorizationRequest.Parameters.Request,
        AuthorizationRequest.Parameters.RequestUri,
    ];

    /// <summary>
    /// The response mode the object names, or else the one outside it. A blank one is none (RFC 6749 section 3.1:
    /// "Parameters sent without a value MUST be treated as if they were omitted from the request").
    /// </summary>
    /// <remarks>
    /// Strict processing starts from an empty request, which leaves the merged one without the object that was sent
    /// outside, and there an outside response mode is ignored as well.
    /// </remarks>
    private static string? ResponseModeOf(AuthorizationRequest outer, AuthorizationRequest merged)
    {
        if (!string.IsNullOrWhiteSpace(merged.ResponseMode))
            return merged.ResponseMode;

        return merged.Request == outer.Request && !string.IsNullOrWhiteSpace(outer.ResponseMode)
            ? outer.ResponseMode
            : null;
    }

    /// <summary>
    /// The <c>prompt</c> values the request model declares supported.
    /// </summary>
    private static readonly string[] SupportedPrompts = DeclaredValuesOf(nameof(AuthorizationRequest.Prompt));

    /// <summary>
    /// The <c>response_mode</c> values the request model declares supported.
    /// </summary>
    private static readonly string[] SupportedResponseModes =
        DeclaredValuesOf(nameof(AuthorizationRequest.ResponseMode));

    /// <summary>
    /// The value list the request model declares on a property, which refuses a value outside it in the query.
    /// </summary>
    private static string[] DeclaredValuesOf(string property) => typeof(AuthorizationRequest)
        .GetProperty(property)!
        .GetCustomAttribute<AllowedValuesAttribute>()!
        .AllowedValues;

    /// <summary>
    /// OIDC Core section 6.1: the response_type and client_id values passed in the OAuth request syntax
    /// MUST match the ones inside the request object when the object carries them. The merge gives
    /// the request object's values precedence, so a mismatch surfaces as the merged value differing
    /// from the outer one - without this check an attacker-supplied object could silently swap the
    /// flow or the client identity relative to what the plain OAuth parameters declared. Under strict processing the
    /// object alone is bound, so an object carrying no client_id is refused here as well (RFC 9101 section 6.3). A prompt
    /// value outside <see cref="SupportedPrompts"/>, or a response mode outside <see cref="SupportedResponseModes"/>,
    /// is refused with invalid_request, as the same value is in the query.
    /// </summary>
    private static Result<AuthorizationRequest, OidcError> ValidateMergedParameters(
        AuthorizationRequest outer,
        AuthorizationRequest merged)
    {
        if (outer.ClientId != null && merged.ClientId != outer.ClientId)
        {
            return new OidcError(
                ErrorCodes.InvalidRequestObject,
                $"The {AuthorizationRequest.Parameters.ClientId} inside the request object " +
                "does not match the one outside of it");
        }

        if (outer.ResponseType != null && merged.ResponseType != null &&
            !outer.ResponseType.ToHashSet(StringComparer.Ordinal).SetEquals(merged.ResponseType))
        {
            return new OidcError(
                ErrorCodes.InvalidRequestObject,
                $"The {AuthorizationRequest.Parameters.ResponseType} inside the request object " +
                "does not match the one outside of it");
        }

        // After the bindings above, whose fault is graver. The object bypasses the adapters' declared prompt values,
        // so the same list is applied here.
        if (merged.Prompt?.Any(value => !SupportedPrompts.Contains(value, StringComparer.Ordinal)) == true)
        {
            return new OidcError(
                ErrorCodes.InvalidRequest,
                $"The {AuthorizationRequest.Parameters.Prompt} inside the request object has a value that is " +
                "not supported");
        }

        if (merged.ResponseMode is { } responseMode &&
            !SupportedResponseModes.Contains(responseMode, StringComparer.Ordinal))
        {
            return new OidcError(
                ErrorCodes.InvalidRequest,
                $"The {AuthorizationRequest.Parameters.ResponseMode} inside the request object has a value that is " +
                "not supported");
        }

        return merged;
    }
}
