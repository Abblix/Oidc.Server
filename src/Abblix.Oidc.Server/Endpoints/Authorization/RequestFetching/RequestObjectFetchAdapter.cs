// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Reflection;
using Abblix.Utils;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.DeclarativeBinding;
using Abblix.Oidc.Server.Endpoints.Authorization.Interfaces;
using Abblix.Oidc.Server.Endpoints.Authorization.Validation;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.RequestObject;
using Abblix.Oidc.Server.Model;

namespace Abblix.Oidc.Server.Endpoints.Authorization.RequestFetching;

/// <summary>
/// Adapter class that implements <see cref="IAuthorizationRequestFetcher"/> to delegate the
/// fetching and processing of request objects to an instance of <see cref="IRequestObjectFetcher"/>.
/// </summary>
/// <param name="requestObjectFetcher">The request object fetcher responsible for fetching and processing
/// the JWT request object.</param>
/// <param name="clientInfoProvider">Finds the client the request names outside the object. Without it the object is
/// not compared with that client.</param>
public class RequestObjectFetchAdapter(
    IRequestObjectFetcher requestObjectFetcher,
    IClientInfoProvider? clientInfoProvider = null) : IAuthorizationRequestFetcher
{
    /// <summary>
    /// Fetches and processes the authorization request by delegating to the request object fetcher.
    /// The request object JWT is validated and its claims are merged into the authorization request.
    /// Client identification is performed using the request parameter, JWT issuer claim, or JWT client_id claim,
    /// with validation ensuring all present sources match.
    /// </summary>
    /// <param name="request">The authorization request to be processed.</param>
    /// <returns>
    /// A task that returns a <see cref="Result{AuthorizationRequest, AuthorizationRequestValidationError}"/>
    /// which either represents a successfully processed request with merged JWT claims or an error indicating
    /// issues with the request object validation (invalid JWT, client identification failure, or claim mismatch).
    /// </returns>
    public async Task<Result<AuthorizationRequest, AuthorizationRequestValidationError>> FetchAsync(
        AuthorizationRequest request)
    {
        // A stored request already had its object applied; reading it again would refuse an object expired meanwhile.
        if (request.PushedRequestUri is not null)
            return request;

        // RFC 9101 sections 5 and 6.3: the object's client_id must match this one, so the client is known before the
        // object is read; one naming none at the authorization endpoint is refused before any decryption or key fetch
        ClientInfo? namedClient = null;
        if (request.Request is not null)
        {
            if (request.ClientId is not { Length: > 0 } clientId)
            {
                // RFC 9126 section 3: a pushed object may come alone, and is held to naming the client that posted it
                if (!request.IsBeingPushed)
                {
                    return ErrorFactory.ValidationError(
                        ErrorCodes.InvalidRequest,
                        $"The {AuthorizationRequest.Parameters.ClientId} parameter is required beside a request object");
                }
            }
            else if (clientInfoProvider is not null)
            {
                namedClient = await clientInfoProvider.TryFindClientAsync(clientId);
                if (namedClient is null)
                    return ErrorFactory.ValidationError(ErrorCodes.UnauthorizedClient, "The client is not authorized");
            }
        }

        var fetchResult = await requestObjectFetcher.FetchAsync(
            namedClient, request, request.Request, client => client.RequestObjectSigningAlgorithm);

        // Strict processing (RFC 9101 section 6.3) drops `request`, so the validated object is carried on, or a client
        // required to sign it would be refused
        return fetchResult
            .Bind(merged => ValidateMergedParameters(request, merged with
            {
                Request = request.Request,
                ResponseMode = ResponseModeOf(request, merged),
            }))
            .MapFailure(error => ErrorFactory.ValidationError(error.Error, error.ErrorDescription));
    }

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
    /// The <c>prompt</c> values the request model declares supported, which the query is held to as it is bound.
    /// </summary>
    private static readonly string[] SupportedPrompts = DeclaredValuesOf(nameof(AuthorizationRequest.Prompt));

    /// <summary>
    /// The <c>response_mode</c> values the request model declares supported, which the query is held to as well.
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
    /// OIDC Core §6.1: the response_type and client_id values passed in the OAuth request syntax
    /// MUST match the ones inside the request object when the object carries them. The merge gives
    /// the request object's values precedence, so a mismatch surfaces as the merged value differing
    /// from the outer one - without this check an attacker-supplied object could silently swap the
    /// flow or the client identity relative to what the plain OAuth parameters declared.
    /// A prompt outside <see cref="SupportedPrompts"/>, or a response mode outside
    /// <see cref="SupportedResponseModes"/>, is refused with invalid_request, as in the query.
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

        if (merged.Prompt.HasValue() && !SupportedPrompts.Contains(merged.Prompt, StringComparer.Ordinal))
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
