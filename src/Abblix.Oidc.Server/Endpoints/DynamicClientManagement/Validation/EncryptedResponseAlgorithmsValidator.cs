// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Tokens.Formatters;
using static Abblix.Oidc.Server.Model.ClientRegistrationRequest;

namespace Abblix.Oidc.Server.Endpoints.DynamicClientManagement.Validation;

/// <summary>
/// Validates the JWE algorithms a client requests for the JWTs this server encrypts or decrypts:
/// <c>id_token_encrypted_response_alg</c>/<c>enc</c> and <c>userinfo_encrypted_response_alg</c>/<c>enc</c>
/// (OIDC Core), <c>introspection_encrypted_response_alg</c>/<c>enc</c> (RFC 9701),
/// <c>request_object_encryption_alg</c>/<c>enc</c> (RFC 9101) and
/// <c>authorization_encrypted_response_alg</c>/<c>enc</c> (JARM section 3). Each key-management (<c>alg</c>) value
/// must appear in the server's supported key-management algorithms and each content-encryption (<c>enc</c>)
/// value in its supported content-encryption algorithms; and each algorithm a JWT this server sends is encrypted under
/// must have a key the client will hold, so a registration that could never be sent the JWT it asked to have encrypted
/// is answered with <c>invalid_client_metadata</c> instead of every such JWT being refused afterwards.
/// </summary>
/// <remarks>
/// OpenID Connect Core 1.0 section 10.2 names the key by the algorithm's family. An asymmetric algorithm needs "a public
/// key used for encryption published by the recipient in its JWK Set document", so a registration naming neither
/// <c>jwks</c> nor <c>jwks_uri</c> has none. A symmetric one needs the key "derived from the client_secret value"
/// (<see cref="ClientSecretEncryptionKey"/>), so the server must hold the secret itself rather than its hash, and the
/// client must be confidential ("Symmetric encryption MUST NOT be used by public (non-confidential) Clients").
/// A key set passed by value is judged here, as it changes only by a registration; whether a key published at the
/// <c>jwks_uri</c> carries the algorithm is not, since the client can change that document after registration, so it is
/// decided where the JWT is encrypted.
/// </remarks>
/// <param name="jwtValidator">Source of the JWE algorithms the server supports (the registered encryptors).</param>
/// <param name="encryptionAlgorithms">Tells which key types a key management algorithm is carried out with. Without it
/// the keys of the client are not judged at registration.</param>
/// <param name="timeProvider">Supplies the time a stored secret's expiry is judged against.</param>
public class EncryptedResponseAlgorithmsValidator(
    IJsonWebTokenValidator jwtValidator,
    EncryptionAlgorithmsProvider? encryptionAlgorithms = null,
    TimeProvider? timeProvider = null)
    : SyncClientRegistrationContextValidator
{
    /// <inheritdoc />
    protected override OidcError? Validate(ClientRegistrationValidationContext context)
        => ValidatePairs(context.Request)
           ?? ValidateSupported(context.Request)
           ?? ValidateKeySources(context);

    /// <summary>
    /// Refuses a content encryption algorithm registered without its key management algorithm. OpenID Connect Dynamic
    /// Client Registration 1.0 section 2: "When id_token_encrypted_response_enc is included,
    /// id_token_encrypted_response_alg MUST also be provided", and the same of the userinfo and request object pairs;
    /// RFC 9701 section 6: "This parameter MUST NOT be specified without setting introspection_encrypted_response_alg";
    /// JARM section 3: "When authorization_encrypted_response_enc is included, authorization_encrypted_response_alg
    /// MUST also be provided".
    /// </summary>
    private static OidcError? ValidatePairs(Model.ClientRegistrationRequest request)
    {
        (string? Method, string MethodName, string? Algorithm, string AlgorithmName)[] pairs =
        [
            (request.IdTokenEncryptedResponseEnc, Parameters.IdTokenEncryptedResponseEnc,
                request.IdTokenEncryptedResponseAlg, Parameters.IdTokenEncryptedResponseAlg),
            (request.UserInfoEncryptedResponseEnc, Parameters.UserInfoEncryptedResponseEnc,
                request.UserInfoEncryptedResponseAlg, Parameters.UserInfoEncryptedResponseAlg),
            (request.IntrospectionEncryptedResponseEnc, Parameters.IntrospectionEncryptedResponseEnc,
                request.IntrospectionEncryptedResponseAlg, Parameters.IntrospectionEncryptedResponseAlg),
            (request.RequestObjectEncryptionEnc, Parameters.RequestObjectEncryptionEnc,
                request.RequestObjectEncryptionAlg, Parameters.RequestObjectEncryptionAlg),
            (request.AuthorizationEncryptedResponseEnc, Parameters.AuthorizationEncryptedResponseEnc,
                request.AuthorizationEncryptedResponseAlg, Parameters.AuthorizationEncryptedResponseAlg),
        ];

        foreach (var (method, methodName, algorithm, algorithmName) in pairs)
        {
            if (method is not null && algorithm is null)
                return ErrorFactory.InvalidClientMetadata($"The {methodName} is registered without {algorithmName}");
        }

        return null;
    }

    private OidcError? ValidateSupported(Model.ClientRegistrationRequest request)
    {
        return ValidateAlg(request.IdTokenEncryptedResponseAlg, Parameters.IdTokenEncryptedResponseAlg)
            ?? ValidateEnc(request.IdTokenEncryptedResponseEnc, Parameters.IdTokenEncryptedResponseEnc)
            ?? ValidateAlg(request.UserInfoEncryptedResponseAlg, Parameters.UserInfoEncryptedResponseAlg)
            ?? ValidateEnc(request.UserInfoEncryptedResponseEnc, Parameters.UserInfoEncryptedResponseEnc)
            ?? ValidateAlg(request.IntrospectionEncryptedResponseAlg, Parameters.IntrospectionEncryptedResponseAlg)
            ?? ValidateEnc(request.IntrospectionEncryptedResponseEnc, Parameters.IntrospectionEncryptedResponseEnc)
            ?? ValidateAlg(request.RequestObjectEncryptionAlg, Parameters.RequestObjectEncryptionAlg)
            ?? ValidateEnc(request.RequestObjectEncryptionEnc, Parameters.RequestObjectEncryptionEnc)
            ?? ValidateAlg(request.AuthorizationEncryptedResponseAlg, Parameters.AuthorizationEncryptedResponseAlg)
            ?? ValidateEnc(request.AuthorizationEncryptedResponseEnc, Parameters.AuthorizationEncryptedResponseEnc);
    }

    /// <summary>
    /// Refuses the first algorithm a JWT this server sends is encrypted under that the client will have no key for. The
    /// request object is left out: the client encrypts it, to a key of this server.
    /// </summary>
    private OidcError? ValidateKeySources(ClientRegistrationValidationContext context)
    {
        // Without the registry a host constructing this validator itself gives, no key is judged
        if (encryptionAlgorithms is null)
            return null;

        var request = context.Request;
        // The fallback each of these JWTs is encrypted with where the client registers no enc
        const string defaultEncryption = ClientJwtEncryption.DefaultContentEncryption;
        (string Name, string? Algorithm, string ContentEncryption)[] encrypted =
        [
            (Parameters.IdTokenEncryptedResponseAlg, request.IdTokenEncryptedResponseAlg,
                request.IdTokenEncryptedResponseEnc ?? defaultEncryption),
            (Parameters.UserInfoEncryptedResponseAlg, request.UserInfoEncryptedResponseAlg,
                request.UserInfoEncryptedResponseEnc ?? defaultEncryption),
            (Parameters.IntrospectionEncryptedResponseAlg, request.IntrospectionEncryptedResponseAlg,
                request.IntrospectionEncryptedResponseEnc ?? defaultEncryption),
            (Parameters.AuthorizationEncryptedResponseAlg, request.AuthorizationEncryptedResponseAlg,
                request.AuthorizationEncryptedResponseEnc ?? defaultEncryption),
        ];

        foreach (var (name, algorithm, contentEncryption) in encrypted)
        {
            if (algorithm is not null &&
                ValidateKeySource(encryptionAlgorithms, context, name, algorithm, contentEncryption) is { } error)
            {
                return error;
            }
        }

        return null;
    }

    private OidcError? ValidateKeySource(
        EncryptionAlgorithmsProvider algorithms,
        ClientRegistrationValidationContext context,
        string name,
        string algorithm,
        string contentEncryption)
    {
        if (!ClientSecretEncryptionKey.IsSymmetric(algorithms, algorithm))
        {
            if (context.Request.JwksUri is not null || Array.Exists(
                    context.Request.Jwks?.Keys ?? [],
                    key => key.Usage is (null or PublicKeyUsages.Encryption) &&
                           algorithms.CanEncrypt(key, algorithm)))
            {
                return null;
            }

            return ErrorFactory.InvalidClientMetadata(
                $"The {name} {algorithm} encrypts to a key the client publishes, but it registers neither " +
                $"{Parameters.JwksUri} nor {Parameters.Jwks} holding an encryption key for it");
        }

        if (ClientSecretEncryptionKey.SizeInBytes(algorithm, contentEncryption) is null)
        {
            return ErrorFactory.InvalidClientMetadata(
                $"The {name} {algorithm} is an algorithm no key is derived from the client secret for");
        }

        if (!HoldsSecret(context))
        {
            return ErrorFactory.InvalidClientMetadata(
                $"The {name} {algorithm} encrypts with a key derived from the client secret, which this client " +
                "does not hold in a form the server can read");
        }

        return null;
    }

    /// <summary>
    /// Validates a JWE key-management (<c>alg</c>) value against the server's supported key-management algorithms.
    /// </summary>
    private OidcError? ValidateAlg(string? alg, string description)
    {
        if (alg is not null && !jwtValidator.EncryptionAlgorithmsSupported.Contains(alg, StringComparer.Ordinal))
        {
            return ErrorFactory.InvalidClientMetadata(
                $"The encryption key-management algorithm for {description} is not supported");
        }

        return null;
    }

    /// <summary>
    /// Validates a JWE content-encryption (<c>enc</c>) value against the server's supported content-encryption
    /// algorithms.
    /// </summary>
    private OidcError? ValidateEnc(string? enc, string description)
    {
        if (enc is not null && !jwtValidator.EncryptionMethodsSupported.Contains(enc, StringComparer.Ordinal))
        {
            return ErrorFactory.InvalidClientMetadata($"The encryption method for {description} is not supported");
        }

        return null;
    }

    /// <summary>
    /// Whether the server will hold the client's secret itself: a new registration keeps it for client_secret_jwt alone,
    /// and an update keeps the secrets the stored client holds (RFC 7592 section 2.2).
    /// </summary>
    private bool HoldsSecret(ClientRegistrationValidationContext context)
    {
        var request = context.Request;
        switch (context.Operation)
        {
            case DynamicClientOperation.Register:
                return request.TokenEndpointAuthMethod == ClientAuthenticationMethods.ClientSecretJwt;

            case DynamicClientOperation.Update:
                if (context.StoredClient is not { } stored)
                    return false;

                // Judged as the client will be after the update: its secrets, under the method it now registers
                var updated = new ClientInfo(stored.ClientId)
                {
                    ClientSecrets = stored.ClientSecrets,
                    TokenEndpointAuthMethod = request.TokenEndpointAuthMethod,
                };
                return ClientSecretEncryptionKey.SecretOf(
                    updated, (timeProvider ?? TimeProvider.System).GetUtcNow()) is not null;

            default:
                throw new InvalidOperationException($"Unsupported dynamic client operation: {context.Operation}");
        }
    }
}
