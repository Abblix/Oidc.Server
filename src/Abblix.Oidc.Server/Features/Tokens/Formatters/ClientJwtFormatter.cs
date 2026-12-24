// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Diagnostics.CodeAnalysis;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace Abblix.Oidc.Server.Features.Tokens.Formatters;

/// <summary>
/// Provides functionality to format JSON Web Tokens (JWTs) issued to clients by the authentication service.
/// This class handles the signing of JWTs and, if configured, their encryption, based on the needs of each client.
/// </summary>
/// <param name="jwtCreator">Creator for issuing JWTs.</param>
/// <param name="clientKeysProvider">Provider for client encryption keys.</param>
/// <param name="serviceKeysProvider">Provider for service signing keys.</param>
/// <param name="options">OIDC configuration options.</param>
/// <param name="encryptionKeyResolver">Chooses the key the JWT is encrypted to under the algorithm the client registered.
/// Without it only a published key declaring that algorithm or none is encrypted to.</param>
/// <param name="logger">Logs each JWT refused, at the level of its cause.</param>
public partial class ClientJwtFormatter(
    IJsonWebTokenCreator jwtCreator,
    IClientKeysProvider clientKeysProvider,
    IAuthServiceKeysProvider serviceKeysProvider,
    IOptions<OidcOptions> options,
    ClientEncryptionKeyResolver? encryptionKeyResolver = null,
    ILogger<ClientJwtFormatter>? logger = null) : IClientJwtFormatter
{
    private readonly ILogger _logger = logger ?? NullLogger<ClientJwtFormatter>.Instance;

    /// <summary>
    /// Asynchronously formats a JWT for a specific client, inferring the encryption metadata from the token's
    /// header <c>typ</c> (id_token/logout_token vs. UserInfo).
    /// </summary>
    /// <param name="token">The JSON Web Token (JWT) to be formatted for the client.</param>
    /// <param name="clientInfo">Information about the client to which the JWT is issued, including any requirements for encryption.</param>
    /// <returns>A task that returns a JWT string formatted and ready for use by the client.</returns>
    [Obsolete("Use FormatAsync(JsonWebToken, ClientInfo, ClientJwtEncryption) with an explicit encryption policy. " +
              "This overload infers the policy from token.Header.Type and is kept for backward compatibility.")]
    public Task<string> FormatAsync(JsonWebToken token, ClientInfo clientInfo)
    {
        // The legacy contract picks the client's registered encryption metadata by JWT type: a logout token
        // uses id_token_encrypted_response_*, everything else (UserInfo) uses userinfo_encrypted_response_*.
        //
        // An ID token no longer lands in the first arm, because it no longer carries a type of its own - which
        // is precisely why this overload is obsolete. Inferring an encryption policy from a header that the
        // specifications do not define was never sound; callers pass the policy explicitly instead.
        var encryption = token.Header.Type switch
        {
            JsonWebTokenTypes.LogoutToken => ClientJwtEncryption.ForIdentityToken(clientInfo, options.Value),
            _ => ClientJwtEncryption.ForUserInfo(clientInfo, options.Value),
        };

        return FormatAsync(token, clientInfo, encryption);
    }

    /// <summary>
    /// Asynchronously formats a JWT for a specific client, signing it with the authentication service's key chosen by
    /// the token's header algorithm and - per the supplied <paramref name="encryption"/> policy - optionally
    /// encrypting it to a key of the client.
    /// </summary>
    /// <param name="token">The JSON Web Token (JWT) to be formatted for the client.</param>
    /// <param name="clientInfo">Information about the client to which the JWT is issued.</param>
    /// <param name="encryption">The encryption policy: which registered client metadata governs encryption, the
    /// content-encryption default, and whether encryption requires a registered key-management algorithm.</param>
    /// <returns>A task that returns a JWT string formatted and ready for use by the client.</returns>
    /// <exception cref="ClientJwtRefusedException">The client registered an encryption algorithm and has no key it can
    /// encrypt to, or no signing key of the server performs the algorithm of the JWT.</exception>
    public async Task<string> FormatAsync(JsonWebToken token, ClientInfo clientInfo, ClientJwtEncryption encryption)
    {
        var signingCredentials = await SigningKeyAsync(clientInfo, token.Header.Algorithm);
        var contentEncryptionAlgorithm = encryption.ContentEncryptionAlgorithm
            ?? encryption.DefaultContentEncryptionAlgorithm;

        if (encryption.KeyManagementAlgorithm is not { } keyEncryptionAlgorithm)
        {
            // OpenID Connect Dynamic Client Registration 1.0 section 2, JARM section 3: omitted means no encryption
            if (encryption.RequireRegisteredAlgorithm)
                return await jwtCreator.IssueAsync(token, signingCredentials);

            var publishedKey = await clientKeysProvider.GetEncryptionKeys(clientInfo).FirstOrDefaultAsync();
            return await jwtCreator.IssueAsync(
                token,
                signingCredentials,
                publishedKey,
                publishedKey?.Algorithm ?? EncryptionAlgorithms.KeyManagement.RsaOaep256,
                contentEncryptionAlgorithm);
        }

        // Never sent in the clear: a client that registered an algorithm expects what is issued to it encrypted
        var encryptingCredentials =
            await EncryptionKeyAsync(clientInfo, keyEncryptionAlgorithm, contentEncryptionAlgorithm)
            ?? throw Refused(clientInfo, new ClientJwtRefusal(
                ClientJwtRefusalCause.NoClientEncryptionKey,
                $"The client {clientInfo.ClientId} has no key its registered {keyEncryptionAlgorithm} can encrypt to"));

        if (signingCredentials is null && encryption.UnsignedIsClaimsSet)
        {
            return await jwtCreator.EncryptClaimsAsync(
                token, encryptingCredentials, keyEncryptionAlgorithm, contentEncryptionAlgorithm);
        }

        return await jwtCreator.IssueAsync(
            token,
            signingCredentials,
            encryptingCredentials,
            keyEncryptionAlgorithm,
            contentEncryptionAlgorithm);
    }

    private async Task<JsonWebKey?> EncryptionKeyAsync(
        ClientInfo clientInfo, string keyEncryptionAlgorithm, string contentEncryptionAlgorithm)
    {
        if (encryptionKeyResolver is not null)
        {
            return await encryptionKeyResolver.ResolveAsync(
                clientInfo, keyEncryptionAlgorithm, contentEncryptionAlgorithm);
        }

        return await clientKeysProvider.GetEncryptionKeys(clientInfo)
            .FirstOrDefaultAsync(key => (key.Algorithm ?? keyEncryptionAlgorithm) == keyEncryptionAlgorithm);
    }

    /// <summary>
    /// The first signing key of the server that performs <paramref name="algorithm"/>, or null for an unsigned token.
    /// A JWT is neither signed with another algorithm than the one the client registered nor sent unsigned in its
    /// place, so where no key performs it the JWT is refused.
    /// </summary>
    private async Task<JsonWebKey?> SigningKeyAsync(ClientInfo clientInfo, string? algorithm)
    {
        if (IsUnsigned(algorithm))
            return null;

        return await serviceKeysProvider.GetSigningKeys(true).FirstOrDefaultAsync(key => key.CanPerform(algorithm))
               ?? throw Refused(clientInfo, new ClientJwtRefusal(
                   ClientJwtRefusalCause.NoSigningKey,
                   $"The client {clientInfo.ClientId} is registered for {algorithm} signatures, which no signing key of " +
                   "the server produces"));
    }

    /// <summary>
    /// Logs <paramref name="refusal"/> at the level of its cause and returns the exception that carries it. Every JWT
    /// issued to a client is refused here, so the callers that record the refusal with their own context do not log its
    /// cause again.
    /// </summary>
    private ClientJwtRefusedException Refused(ClientInfo clientInfo, ClientJwtRefusal refusal)
    {
        LogJwtNotIssued(refusal.LogLevel, clientInfo.ClientId, refusal.Cause, refusal.ErrorDescription);
        return new ClientJwtRefusedException(refusal);
    }

    private static bool IsUnsigned([NotNullWhen(false)] string? algorithm)
        => algorithm is null or SigningAlgorithms.None;
}
