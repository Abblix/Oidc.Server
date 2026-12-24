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
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.Tokens.Validation;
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
/// <param name="clientInfoProvider">Finds a client the request object names other than the one the request names
/// outside it.</param>
/// <param name="options">Options that define how request object validation is handled, including whether
/// request objects must be signed.</param>
/// <param name="timeProvider">The clock a profile's bound on how far in the past a request object's nbf may lie
/// is measured against.</param>
public partial class RequestObjectFetcher(
    ILogger<RequestObjectFetcher> logger,
    IJsonObjectBinder jsonObjectBinder,
    IServiceProvider serviceProvider,
    IClientInfoProvider clientInfoProvider,
    IOptionsSnapshot<OidcOptions> options,
    TimeProvider timeProvider) : IRequestObjectFetcher
{
    /// <summary>
    /// Fetches and processes the request object by validating its JWT and binding the payload to the request model.
    /// </summary>
    /// <typeparam name="T">The type of the request model.</typeparam>
    /// <param name="tenant">The tenant the request is served at.</param>
    /// <param name="client">The client the request names outside the object, or null.</param>
    /// <param name="request">The initial request model to bind the JWT payload to.</param>
    /// <param name="requestObject">The JWT contained within the request, if any.</param>
    /// <param name="requiredSigningAlgorithm">An optional selector returning the signing algorithm the
    /// request object must use for a given client, or <c>null</c> to impose no per-client requirement.</param>
    /// <param name="forbiddenMembers">Parameters the request object must not include.</param>
    /// <param name="whyRefused">The request kind's own rule on the validated token: why it refuses it, or null.</param>
    /// <returns>
    /// A task representing the asynchronous operation. The task result contains an <see cref="Result{T, AuthError}"/>
    /// which either represents a successfully processed request or an error indicating issues with the JWT validation.
    /// </returns>
    /// <remarks>
    /// This method is used to decode and validate the JWT contained in the request. If the JWT is valid, the payload
    /// is bound to the request model. If the JWT is invalid, an error is returned and logged.
    /// </remarks>
    public async Task<Result<T, OidcError>> FetchAsync<T>(
        TenantDefinition tenant,
        ClientInfo? client,
        T request,
        string? requestObject,
        Func<ClientInfo, string?>? requiredSigningAlgorithm,
        string[] forbiddenMembers,
        Func<JsonWebToken, string?> whyRefused)
        where T : class
    {
        if (!requestObject.HasValue())
            return request;

        var validationResult = await ValidateAsync(tenant, client, requestObject, requiredSigningAlgorithm);
        return await validationResult.BindAsync<T>(
            async validated =>
            {
                var (token, issuer) = validated;

                if (Refusal(client, issuer, token, forbiddenMembers, whyRefused) is { } refusal)
                    return refusal;

                return await BindPayloadAsync(tenant, issuer, request, requestObject, token.Payload.Json);
            });
    }

    /// <summary>
    /// The checks a validated request object passes before its parameters are used, as a Chain of Responsibility:
    /// each answers with a refusal or hands the object on, and the first refusal is the answer.
    /// </summary>
    /// <param name="namedClient">The client the request names outside the object, or null.</param>
    /// <param name="issuer">The client the object resolved to.</param>
    /// <param name="token">The validated request object.</param>
    /// <param name="forbiddenMembers">Parameters the request object must not include.</param>
    /// <param name="whyRefused">The request kind's own rule on the validated token.</param>
    private static OidcError? Refusal(
        ClientInfo? namedClient,
        ClientInfo issuer,
        JsonWebToken token,
        string[] forbiddenMembers,
        Func<JsonWebToken, string?> whyRefused)
        => IssuedByAnotherClient(namedClient, issuer)
           ?? IncludedForbiddenMember(token.Payload.Json, forbiddenMembers)
           ?? RefusedByTheRequestKind(token, whyRefused);

    /// <summary>
    /// Judged on the members the object carries rather than on the bound model, which cannot tell one included with a
    /// null value, and whose merge carries an outer parameter of the same name the object lacks.
    /// </summary>
    private static OidcError? IncludedForbiddenMember(JsonObject payload, string[] forbiddenMembers)
        => forbiddenMembers.FirstOrDefault(payload.ContainsKey) is { } included
            ? InvalidRequestObject($"The request object must not include the {included} parameter")
            : null;

    /// <summary>
    /// The refusal of the request kind's own rule, such as what CIBA Core 1.0 section 7.1.1 requires of a signed
    /// authentication request, or null when the rule accepts the object.
    /// </summary>
    private static OidcError? RefusedByTheRequestKind(JsonWebToken token, Func<JsonWebToken, string?> whyRefused)
        => whyRefused(token) is { } refusal ? InvalidRequestObject(refusal) : null;

    /// <summary>
    /// Binds the request object's parameters to the request model, over the outer request or, under strict
    /// processing, alone.
    /// </summary>
    /// <param name="tenant">The tenant the request is served at.</param>
    /// <param name="issuer">The client the object resolved to, whose profile may demand strict processing.</param>
    /// <param name="request">The request model as received outside the object.</param>
    /// <param name="requestObject">The JWT that carried the object.</param>
    /// <param name="payload">The object's parameters.</param>
    private async Task<Result<T, OidcError>> BindPayloadAsync<T>(
        TenantDefinition tenant,
        ClientInfo issuer,
        T request,
        string requestObject,
        JsonObject payload)
        where T : class
    {
        // RFC 9101 section 6.3 strict processing ignores outside parameters when the host or the client's profile asks;
        // otherwise the OpenID Connect Core section 6.1 merge applies.
        var strict = options.Value.IgnoreParametersOutsideRequestObject
            || SecurityProfileRequirements.For(issuer, tenant.DefaultSecurityProfile)
                .RequireStrictRequestObjectProcessing;

        // Otherwise a scope named only outside would get the client's default, though FAPI 1.0 Part 2 section 5.2.2
        // takes only the signed object's parameters.
        if (strict && StrictProcessing.WhyRefused(payload) is { } refusal)
            return InvalidRequestObject(refusal);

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
            // A member the request object carries in a shape its parameter cannot take, such as a negative
            // max_age, is the client's malformed object rather than a fault of the server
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
    /// Validates the JWT request object to ensure it complies with the required signing algorithm
    /// and structure, based on the OIDC options.
    /// </summary>
    /// <param name="tenant">The tenant the request is served at.</param>
    /// <param name="namedClient">The client the request names outside the object, or null.</param>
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
        TenantDefinition tenant,
        ClientInfo? namedClient,
        string requestObject,
        Func<ClientInfo, string?>? requiredSigningAlgorithm)
    {
        // aud is checked only when present (RFC 9101 section 4, OIDC Core section 6.1): none is accepted, another OP's
        // is not. Signatures are demanded only under RequireSignedRequestObject.
        var validationOptions = ValidationOptions.ValidateIssuer |
                                ValidationOptions.ValidateIssuerSigningKey |
                                ValidationOptions.ValidateLifetime |
                                ValidationOptions.ValidateAudience;

        if (options.Value.RequireSignedRequestObject)
            validationOptions |= ValidationOptions.RequireSignedTokens;

        using var scope = serviceProvider.CreateScope();
        var tokenValidator = scope.ServiceProvider.GetRequiredService<IClientJwtValidator>();

        // The client named outside is known first, so its profile bounds every layer (FAPI 1.0 Part 2 section 8.6.1).
        // The type is judged below, in the request object's error vocabulary.
        var result = await tokenValidator.ValidateAsync(
            tenant,
            namedClient,
            clientInfoProvider,
            requestObject,
            TokenTypePolicy.CheckedByCaller,
            signingAlgorithms: null,
            validationOptions);

        return result.Match<Result<(JsonWebToken Token, ClientInfo Client), OidcError>>(
            validJwt =>
            {
                var profile = SecurityProfileRequirements.For(validJwt.Client, tenant.DefaultSecurityProfile);
                if (RequestObjectHeaderRules.WhyRefused(validJwt.Token, validJwt.Client, profile) is { } headerRefusal)
                    return new OidcError(ErrorCodes.InvalidRequestObject, headerRefusal);

                // Pins the algorithm to the one the client registered, so it cannot use a weaker one its key supports.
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

                // FAPI 1.0 Part 2 section 5.2.2 claims are judged here, as the profile is the client's, known only after
                // validation.
                var profileRefusal = RequestObjectProfileRules.WhyRefused(
                    profile,
                    validJwt.Token.Payload,
                    tenant,
                    timeProvider.GetUtcNow());

                if (profileRefusal != null)
                {
                    LogRefusedByProfile(validJwt.Client.ClientId, Sanitized.Value(profileRefusal));
                    return InvalidRequestObject(profileRefusal);
                }

                return (validJwt.Token, validJwt.Client);
            },
            error => InvalidRequestObject(error));
    }

    /// <summary>
    /// The object is held to the profile of the client the request names outside it, which is that client's object
    /// only when that client issued it. CIBA Core 1.0 section 7.1.1: "The Issuer claim MUST be the client_id of the
    /// OAuth Client"; RFC 9101 section 6.3: "The client ID values in the "client_id" request parameter and in the
    /// Request Object "client_id" claim MUST be identical".
    /// </summary>
    private static OidcError? IssuedByAnotherClient(ClientInfo? namedClient, ClientInfo issuer)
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
