// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Text.Json;
using System.Text.Json.Nodes;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Endpoints.Authorization.RequestFetching;
using Abblix.Oidc.Server.Endpoints.BackChannelAuthentication.RequestFetching;
using Abblix.Oidc.Server.Endpoints.Configuration.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Issuer;
using Abblix.Oidc.Server.Features.Tokens.Validation;
using Abblix.Oidc.Server.Model;
using Abblix.Utils;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Abblix.Oidc.Server.Features.RequestObject;

/// <summary>
/// Provides functionality to validate and process JWT request objects, binding their payloads to a request model.
/// This class is typically used in OpenID Connect flows where request parameters are passed as JWTs.
/// </summary>
/// <param name="logger">The logger for recording debug information and warnings.</param>
/// <param name="jsonObjectBinder">The binder for converting JSON payloads into request objects.</param>
/// <param name="serviceProvider">The service provider used for resolving dependencies at runtime.</param>
/// <param name="options">Options that define how request object validation is handled, including whether
/// request objects must be signed.</param>
public partial class RequestObjectFetcher(
    ILogger<RequestObjectFetcher> logger,
    IJsonObjectBinder jsonObjectBinder,
    IServiceProvider serviceProvider,
    IOptionsSnapshot<OidcOptions> options) : IRequestObjectFetcher
{
    /// <summary>
    /// Fetches and processes the request object by validating its JWT and binding the payload to the request model.
    /// </summary>
    /// <typeparam name="T">The type of the request model.</typeparam>
    /// <param name="request">The initial request model to bind the JWT payload to.</param>
    /// <param name="requestObject">The JWT contained within the request, if any.</param>
    /// <param name="requiredSigningAlgorithm">An optional selector returning the signing algorithm the
    /// request object must use for a given client, or <c>null</c> to impose no per-client requirement.</param>
    /// <returns>
    /// A task representing the asynchronous operation. The task result contains an <see cref="Result{T, AuthError}"/>
    /// which either represents a successfully processed request or an error indicating issues with the JWT validation.
    /// </returns>
    /// <remarks>
    /// This method is used to decode and validate the JWT contained in the request. If the JWT is valid, the payload
    /// is bound to the request model. If the JWT is invalid, an error is returned and logged.
    /// </remarks>
    public async Task<Result<T, OidcError>> FetchAsync<T>(
        T request,
        string? requestObject,
        Func<ClientInfo, string?>? requiredSigningAlgorithm = null)
        where T : class
    {
        if (!requestObject.HasValue())
            return request;

        // Read off the request, so a host's own fetcher deriving from this one or wrapping it passes the name on as well
        var clientId = (request as AuthorizationRequest)?.ClientId;

        var validationResult = await ValidateAsync(clientId, requestObject, requiredSigningAlgorithm);
        return await validationResult.BindAsync<T>(
            async validated =>
            {
                var (token, client) = validated;
                if (WhyRefusedByTheRequestKind(request, token) is { } refusal)
                    return InvalidRequestObject(refusal);

                return await BindPayloadAsync(client, request, requestObject, token.Payload.Json);
            }
        );
    }

    /// <summary>
    /// Binds the request object's parameters to the request model, over the outer request or, under strict
    /// processing, alone.
    /// </summary>
    /// <param name="issuer">The client the object resolved to, whose profile may demand strict processing.</param>
    /// <param name="request">The request model as received outside the object.</param>
    /// <param name="requestObject">The JWT that carried the object.</param>
    /// <param name="payload">The object's parameters.</param>
    private async Task<Result<T, OidcError>> BindPayloadAsync<T>(
        ClientInfo issuer,
        T request,
        string requestObject,
        JsonObject payload)
        where T : class
    {
        // RFC 9101 section 6.3 strict processing ignores outside parameters when the host or the client's profile asks.
        // Otherwise the OpenID Connect Core section 6.1 merge applies.
        var strict = options.Value.IgnoreParametersOutsideRequestObject
            || SecurityProfileRequirements.For(issuer, options.Value.DefaultSecurityProfile)
                .RequireStrictRequestObjectProcessing;

        // Otherwise a scope named only outside would get the client's default
        if (strict && StrictProcessing.WhyRefused(payload) is { } incomplete)
            return InvalidRequestObject(incomplete);

        var target = strict ? Activator.CreateInstance<T>() : request;

        T? updatedRequest;
        IReadOnlyList<string> ignored;
        try
        {
            updatedRequest = await jsonObjectBinder.BindModelAsync(payload, target);
            ignored = strict ? StrictProcessing.IgnoredOutsideParameters(request, requestObject, payload) : [];
        }
        catch (JsonException)
        {
            // A member in a shape its parameter cannot take is the client's malformed object rather than a
            // fault of the server.
            return InvalidRequestObject("The request object, or the request beside it, carries a parameter of the wrong shape");
        }

        if (updatedRequest == null)
            return InvalidRequestObject("Unable to bind request object");

        // Strict mode drops outside parameters silently, so an operator is told which never take effect
        if (ignored.Count > 0)
            LogParametersOutsideRequestObjectIgnored(string.Join(", ", ignored));

        return updatedRequest;
    }

    /// <summary>
    /// The rule the kind of <paramref name="request"/> has for its validated object: why it refuses it, or null.
    /// </summary>
    private string? WhyRefusedByTheRequestKind(object request, JsonWebToken token) => request switch
    {
        AuthorizationRequest authorizationRequest
            => AuthorizationRequestObjectRules.WhyRefused(authorizationRequest, token),
        BackChannelAuthenticationRequest => SignedAuthenticationRequestRules.WhyRefused(
            token,
            serviceProvider.GetRequiredService<IIssuerProvider>().GetIssuer(),
            serviceProvider.GetRequiredService<IJwtAlgorithmsProvider>()
                .BackChannelAuthenticationRequestSigningAlgValuesSupported),
        _ => null,
    };

    /// <summary>
    /// Validates the JWT request object to ensure it complies with the required signing algorithm
    /// and structure, based on the OIDC options.
    /// </summary>
    /// <param name="clientId">The client the request names outside the object, or null.</param>
    /// <param name="requestObject">The JWT request object to be validated.</param>
    /// <param name="requiredSigningAlgorithm">An optional selector returning the signing algorithm the
    /// request object must use for a given client, or <c>null</c> to impose no per-client requirement.</param>
    /// <returns>
    /// A task representing the asynchronous operation. The task result contains a <see cref="Result{JsonObject, AuthError}"/>
    /// indicating whether the JWT is valid or contains errors.
    /// </returns>
    /// <remarks>
    /// This method uses the configured OIDC options to determine whether the JWT must be signed and validates
    /// it accordingly. It retrieves a validator service from the DI container to perform the validation.
    /// </remarks>
    private async Task<Result<(JsonWebToken Token, ClientInfo Client), OidcError>> ValidateAsync(
        string? clientId,
        string requestObject,
        Func<ClientInfo, string?>? requiredSigningAlgorithm)
    {
        // Always validate issuer when present (but accept missing issuer)
        // Always validate signatures when present (ValidateIssuerSigningKey)
        // Always validate lifetime (exp/nbf claims) if present
        // RFC 9101 §4 / OIDC Core §6.1: the aud of a request object SHOULD be the OP - when the
        // object carries an audience, reject values addressed to another server (a request object
        // minted for a different OP must not be replayable here); an absent aud stays accepted.
        // Only require signed tokens when RequireSignedRequestObject is true
        var validationOptions = ValidationOptions.ValidateIssuer |
                                ValidationOptions.ValidateIssuerSigningKey |
                                ValidationOptions.ValidateLifetime |
                                ValidationOptions.ValidateAudience;

        if (options.Value.RequireSignedRequestObject)
            validationOptions |= ValidationOptions.RequireSignedTokens;

        using var scope = serviceProvider.CreateScope();
        var tokenValidator = scope.ServiceProvider.GetRequiredService<IClientJwtValidator>();
        var result = await tokenValidator.ValidateAsync(clientId, requestObject, validationOptions);

        return result.Match<Result<(JsonWebToken Token, ClientInfo Client), OidcError>>(
            validJwt =>
            {
                // A request object carries authorization request parameters; it is not a token. RFC 9101 §4
                // names its media type as "application/oauth-authz-req+jwt" while noting that "some existing
                // deployments may alternatively be using the type application/jwt", so the exact value cannot
                // be demanded of a conformant client. What can be refused is a JWT declaring itself some
                // other type this class names, which is one being replayed where request parameters belong -
                // the confusion RFC 8725 §3.11 describes. The client signs this one, so the kinds within its
                // reach are not only the ones this server issued.
                var tokenType = validJwt.Token.Header.Type;
                if (!JwtTypes.IsPermitted(tokenType, JsonWebTokenTypes.RequestObject))
                {
                    return new OidcError(
                        ErrorCodes.InvalidRequestObject,
                        $"A token of type '{tokenType}' cannot be used as a request object");
                }

                // RFC 9101 §10.5: a client registered with require_signed_request_object committed
                // to SIGNED request objects - an unsigned (alg=none) object satisfies the
                // structural check but not the commitment.
                if (validJwt.Client.RequireSignedRequestObject && UnsecuredToken.Is(validJwt.Token))
                {
                    return new OidcError(
                        ErrorCodes.InvalidRequestObject,
                        "The client is required to sign its request objects");
                }

                // Pin the request object's alg to what the resolved client registered for this
                // request-object kind. The signature is already verified; this rejects a request
                // object signed with a different (e.g. weaker) algorithm than the client registered.
                var requiredAlgorithm = requiredSigningAlgorithm?.Invoke(validJwt.Client);
                if (requiredAlgorithm.HasValue() &&
                    !string.Equals(validJwt.Token.Header.Algorithm, requiredAlgorithm, StringComparison.Ordinal))
                {
                    LogSigningAlgorithmMismatch(
                        validJwt.Client.ClientId, validJwt.Token.Header.Algorithm, requiredAlgorithm);
                    return new OidcError(
                        ErrorCodes.InvalidRequestObject,
                        "The request object signing algorithm does not match the client's registered algorithm");
                }

                return (validJwt.Token, validJwt.Client);
            },
            error => InvalidRequestObject(error));
    }

    /// <summary>
    /// Why an object issued by another client than the one the request names is refused, or null. CIBA Core 1.0
    /// section 7.1.1: "The Issuer claim MUST be the client_id of the OAuth Client"; RFC 9101 section 6.3: "The client
    /// ID values in the "client_id" request parameter and in the Request Object "client_id" claim MUST be identical".
    /// </summary>
    internal static OidcError? IssuedByAnotherClient(ClientInfo? namedClient, ClientInfo issuer)
        => namedClient != null && !string.Equals(issuer.ClientId, namedClient.ClientId, StringComparison.Ordinal)
            ? InvalidRequestObject("The request object is issued by a client other than the one the request names")
            : null;

    private OidcError InvalidRequestObject(JwtValidationError error)
    {
        LogInvalidToken(Sanitized.Value(error));
        return new OidcError(ErrorCodes.InvalidRequestObject, "The request object is invalid.");
    }

    private static OidcError InvalidRequestObject(string description)
        => new(ErrorCodes.InvalidRequestObject, description);
}
