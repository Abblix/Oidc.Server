// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Issuer;
using Abblix.Utils;
using Microsoft.Extensions.Logging;
using Abblix.Oidc.Server.Common.Configuration;
using System.Diagnostics.CodeAnalysis;
using Microsoft.Extensions.Options;

namespace Abblix.Oidc.Server.Features.Tokens.Validation;

/// <summary>
/// Validates JWTs issued by clients to the authentication service, supporting scenarios such as private JWT client
/// authentication and the validation of request objects. This class plays a crucial role in ensuring that
/// tokens received from clients are legitimate, properly signed, and authorized for use within
/// the authentication service.
/// </summary>
/// <remarks>
/// The class is used for validating tokens like client authentication JWTs and request objects in OpenID Connect
/// flows. It checks the authenticity of the JWT issuer, audience, and cryptographic signatures to ensure that
/// only valid and authorized clients can interact with the authentication service.
/// A class deriving from this one is asked through the overload without a client identifier, so a check it adds there
/// always runs. A host that adds a check and has an unsecured token speak for the client named outside it wraps this
/// class and forwards both overloads.
/// </remarks>
/// <param name="logger">The logger used for recording validation activities and outcomes.</param>
/// <param name="requestInfoProvider">Provides information about the current request, including the request URI.</param>
/// <param name="tokenValidator">The service used to perform core JWT validation.</param>
/// <param name="clientInfoProvider">Provides access to client information for validation purposes.</param>
/// <param name="clientJwksProvider">Provides access to the client's JSON Web Keys (JWKs) for verifying signatures.</param>
/// <param name="issuerProvider">Provides the authorization server's issuer identifier for audience validation.</param>
/// <param name="serviceKeysProvider">Provides the server's own private keys used to decrypt request
/// objects that the client encrypted to the server (RFC 9101 section 6.1).</param>
/// <param name="oidcOptions">Carries the security profile every client is held to, and the default
/// a client without one of its own falls back to.</param>
/// <param name="timeProvider">Judges the token's timestamps against the client's own profile, once
/// the client is known.</param>
[SuppressMessage("SonarQube", "S107:Methods should not have too many parameters",
    Justification = "Every dependency is used: two resolve the client and its keys, two the server's own address and keys, and the options carry the security profile whose tolerance this validator applies. Splitting the class is a separate question from the profile it now reads.")]
public partial class ClientJwtValidator(
    ILogger<ClientJwtValidator> logger,
    IRequestInfoProvider requestInfoProvider,
    IJsonWebTokenValidator tokenValidator,
    IClientInfoProvider clientInfoProvider,
    IClientKeysProvider clientJwksProvider,
    IIssuerProvider issuerProvider,
    IAuthServiceKeysProvider serviceKeysProvider,
    IOptions<OidcOptions> oidcOptions,
    TimeProvider timeProvider) : IClientJwtValidator
{
    private SecurityProfileRequirements Profile
        => SecurityProfileRequirements.Resolve(oidcOptions.Value.DefaultSecurityProfile);

    /// <summary>
    /// Validates the JWT issued by a client, ensuring that it meets the expected criteria for issuer, audience,
    /// and cryptographic signatures. This method is used in scenarios such as private JWT client authentication
    /// and request object validation.
    /// </summary>
    /// <param name="jwt">The JWT to validate.</param>
    /// <param name="options">Options to customize the validation process.</param>
    /// <returns>
    /// A task that returns a Result containing either a ValidJsonWebToken on success,
    /// or a JwtValidationError on failure.
    /// </returns>
    public Task<Result<ValidJsonWebToken, JwtValidationError>> ValidateAsync(
        string jwt,
        ValidationOptions options = ValidationOptions.Default)
        => ValidateForAsync(null, jwt, options);

    // C# maps this member of a host's deriving class here even where that class implements the other overload anew, so
    // such a class is asked through its own
    Task<Result<ValidJsonWebToken, JwtValidationError>> IClientJwtValidator.ValidateAsync(
        string? clientId,
        string jwt,
        ValidationOptions options)
        => GetType() == typeof(ClientJwtValidator)
            ? ValidateForAsync(clientId, jwt, options)
            : ((IClientJwtValidator)this).ValidateAsync(jwt, options);

    /// <summary>
    /// Validates the JWT as the public overload describes, for a request naming <paramref name="clientId"/> outside it.
    /// </summary>
    private async Task<Result<ValidJsonWebToken, JwtValidationError>> ValidateForAsync(
        string? clientId,
        string jwt,
        ValidationOptions options)
    {
        var context = new ValidationContext(clientInfoProvider, clientJwksProvider);

        var result = await tokenValidator.ValidateAsync(
            jwt,
            new ValidationParameters
            {
                Options = options,
                ValidateAudience = ValidateAudience,
                ValidateIssuer = context.ValidateIssuer,
                ResolveIssuerSigningKeys = issuer => context.ResolveIssuerSigningKeys(issuer),
                RefetchIssuerSigningKeys = issuer => context.ResolveIssuerSigningKeys(issuer, refetch: true),
                // RFC 9101 section 6.1: a request object may be JWE-encrypted to the server. Decrypt it with
                // the server's own private keys; the inner JWS is then verified with the client's key
                // via ResolveIssuerSigningKeys. Harmless for plain JWS client assertions (the JWE path
                // only runs for an actual JWE token).
                ResolveTokenDecryptionKeys = _ => serviceKeysProvider.GetEncryptionKeys(true),
                // The tolerance belongs to the profile this deployment is held to, ceiling
                // included.
                ClockSkew = Profile.ClockSkewOrDefault(),
            });

        if (result.TryGetFailure(out var error))
        {
            LogValidationFailed(error.GetType().Name, error.ToString());
            return error;
        }

        var validatedToken = result.GetSuccess();

        var determined = await DetermineClientAsync(clientId, context, validatedToken);
        if (determined.TryGetFailure(out var undetermined))
            return undetermined;

        var tokenClient = determined.GetSuccess();

        // The pass above ran under the DEPLOYMENT's window, because the client is identified from the
        // token being validated and is not known until that has finished. A client naming a profile
        // of its own may be held to a tighter one, and this is the first line where there is a client
        // to ask. It only narrows: a deployment-wide profile is a floor, so no client's window is
        // wider than the one already applied.
        //
        // The same flag the pass above reads, because the caller's options are handed to it
        // unchanged where the validation parameters are built. Not symmetry for its own sake: a
        // caller that opted out of time handling must not meet the timestamp accessors either,
        // since they throw on a value outside the range DateTimeOffset can hold.
        if (options.HasFlag(ValidationOptions.ValidateLifetime))
        {
            // Read through the same door the first pass uses rather than the accessors: the first
            // pass belongs to whichever validator the host registered, which may not have read these
            // claims, and an unreadable one is a refusal here as it is there.
            if (!validatedToken.Payload.TryReadTimestamps(
                    out var notBefore, out var expiresAt, out var issuedAt, out var whyUnreadable))
            {
                LogTimestampUnreadable(tokenClient.ClientId, whyUnreadable);
                return new JwtValidationError(JwtError.InvalidToken, whyUnreadable);
            }

            var refusal = SecurityProfileRequirements
                .For(tokenClient, oidcOptions.Value.DefaultSecurityProfile)
                .ClockSkewOrDefault()
                .WhyRefused(timeProvider.GetUtcNow(), notBefore, expiresAt, issuedAt);

            if (refusal != null)
            {
                LogTimestampsOutsideTheClientsProfile(tokenClient.ClientId, refusal);
                return new JwtValidationError(JwtError.InvalidToken, refusal);
            }
        }

        LogValidationSucceeded(tokenClient.ClientId);
        return new ValidJsonWebToken(validatedToken, tokenClient);
    }

    /// <summary>
    /// Settles the client the token speaks for on <paramref name="context"/>: the one its issuer resolved to, else the
    /// one its client_id claim names, else, for an unsecured token naming neither, the one the request names.
    /// </summary>
    /// <returns>The client, or the refusal when the token names two clients or none can be determined.</returns>
    private async Task<Result<ClientInfo, JwtValidationError>> DetermineClientAsync(
        string? clientId,
        ValidationContext context,
        JsonWebToken validatedToken)
    {
        var clientIdFromJwt = validatedToken.Payload.ClientId;
        if (clientIdFromJwt != null)
        {
            if (context.ClientInfo == null)
            {
                // No client found by issuer, try client_id claim
                context.ClientInfo = await clientInfoProvider.TryFindClientAsync(clientIdFromJwt);
            }
            else if (context.ClientInfo.ClientId != clientIdFromJwt)
            {
                // Both issuer and client_id present but don't match
                LogClientIdMismatch(context.ClientInfo.ClientId, clientIdFromJwt);

                return new JwtValidationError(
                    JwtError.InvalidToken,
                    $"Client ID mismatch: issuer resolves to '{context.ClientInfo.ClientId}', but client_id claim is '{clientIdFromJwt}'");
            }
        }

        // OpenID Connect Core 1.0 section 6.1 wants iss only if signed, so an unsigned object naming no client speaks
        // for the outer one; a signed one is keyed by it.
        if (context.ClientInfo == null && clientIdFromJwt == null && clientId != null &&
            string.IsNullOrEmpty(validatedToken.Payload.Issuer) && UnsecuredToken.Is(validatedToken))
            context.ClientInfo = await clientInfoProvider.TryFindClientAsync(clientId);

        if (context.ClientInfo == null)
        {
            LogClientNotDetermined();
            return new JwtValidationError(JwtError.InvalidToken, "Unable to determine client from JWT");
        }

        return context.ClientInfo;
    }

    /// <summary>
    /// Validates the audience by checking if it matches either the request URI (token endpoint)
    /// or the authorization server's issuer identifier.
    /// Per RFC 7523 Section 3 and OpenID Connect Core 1.0 Section 9, both values are acceptable.
    /// </summary>
    /// <param name="audiences">The collection of audiences to validate against valid audience values.</param>
    /// <returns>A task that returns whether the audience is valid.</returns>
    private Task<bool> ValidateAudience(IEnumerable<string> audiences)
    {
        var requestUri = requestInfoProvider.RequestUri;
        var issuer = issuerProvider.GetIssuer();

        var materializedAudiences = audiences.Materialize();
        var result = materializedAudiences.Contains(requestUri) || materializedAudiences.Contains(issuer);
        if (!result)
        {
            LogAudienceValidationFailed(Sanitized.Values(materializedAudiences), requestUri, issuer);
        }

        return Task.FromResult(result);
    }

    /// <summary>
    /// Encapsulates the validation context for a single JWT validation operation.
    /// Holds client information that gets populated during the validation process.
    /// </summary>
    private sealed class ValidationContext(
        IClientInfoProvider clientInfoProvider,
        IClientKeysProvider clientJwksProvider)
    {
        /// <summary>
        /// Holds client information after the issuer has been successfully validated.
        /// </summary>
        public ClientInfo? ClientInfo { get; set; }

        /// <summary>
        /// Tracks whether client lookup has been performed to avoid duplicate lookups.
        /// </summary>
        private bool _clientLookupPerformed;

        /// <summary>
        /// Validates the issuer by attempting to match it with known client information. Ensures that the JWT issuer
        /// corresponds to an authorized client, and handles scenarios where client information is already known.
        /// If issuer is not present (null or empty), validation succeeds, and the client is determined after it.
        /// </summary>
        /// <param name="issuer">The issuer value to validate.</param>
        /// <returns>
        /// A task that returns whether the issuer is valid
        /// and corresponds to an authorized client.
        /// </returns>
        /// <exception cref="InvalidOperationException">
        /// Thrown if attempting to validate a different issuer than the one
        /// associated with the stored client information.
        /// </exception>
        public async Task<bool> ValidateIssuer(string issuer)
        {
            // If issuer is not present, accept it: DetermineClientAsync settles the client
            if (string.IsNullOrEmpty(issuer))
                return true;

            if (!_clientLookupPerformed)
            {
                // Attempt to find the client by issuer
                ClientInfo = await clientInfoProvider.TryFindClientAsync(issuer);
                _clientLookupPerformed = true;
            }

            return ClientInfo?.ClientId == issuer;
        }

        /// <summary>
        /// Asynchronously resolves the signing keys for a validated issuer's JWTs, allowing the authentication service
        /// to verify the JWT signature.
        /// If issuer is not present, returns empty sequence as client will be identified by client_id claim.
        /// </summary>
        /// <param name="issuer">The issuer URL whose signing keys are to be resolved.</param>
        /// <param name="refetch">Whether to read the client's published keys again past the copy held.</param>
        /// <returns>
        /// An asynchronous stream of <see cref="JsonWebKey" /> objects representing the issuer's signing keys.
        /// </returns>
        public async IAsyncEnumerable<JsonWebKey> ResolveIssuerSigningKeys(string issuer, bool refetch = false)
        {
            // If issuer is not present, return empty sequence - client will be identified by client_id claim
            if (string.IsNullOrEmpty(issuer))
                yield break;

            if (!await ValidateIssuer(issuer))
                yield break;

            var clientInfo = ClientInfo.NotNull(nameof(ClientInfo));
            var keys = refetch
                ? clientJwksProvider.GetSigningKeys(clientInfo, refetch: true)
                : clientJwksProvider.GetSigningKeys(clientInfo);
            await foreach (var key in keys)
                yield return key;
        }
    }
}
