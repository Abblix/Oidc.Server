// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Text;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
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
/// <param name="encryptor">Encrypts a response the client registered as encrypted and not signed. Without it such a
/// response is an unsigned JWT inside the encrypted one.</param>
/// <param name="timeProvider">Supplies the time a client secret's expiry is judged against, the system clock without
/// it.</param>
public class ClientJwtFormatter(
    IJsonWebTokenCreator jwtCreator,
    IClientKeysProvider clientKeysProvider,
    IAuthServiceKeysProvider serviceKeysProvider,
    IOptions<OidcOptions> options,
    IJsonWebTokenEncryptor? encryptor = null,
    TimeProvider? timeProvider = null) : IClientJwtFormatter
{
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
    /// <exception cref="ClientEncryptionKeyNotFoundException">The client registered a key management algorithm and has
    /// no key for it.</exception>
    public async Task<string> FormatAsync(JsonWebToken token, ClientInfo clientInfo, ClientJwtEncryption encryption)
    {
        var signingCredentials = await serviceKeysProvider.GetSigningKeys(true)
            .FirstByAlgorithmAsync(token.Header.Algorithm);

        // OpenID Connect Dynamic Client Registration 1.0 section 2 and JARM section 3: no encryption where the client
        // registered no key management algorithm
        if (encryption is { RequireRegisteredAlgorithm: true, KeyManagementAlgorithm: null })
            return await jwtCreator.IssueAsync(token, signingCredentials);

        var contentEncryptionAlgorithm = encryption.ContentEncryptionAlgorithm
            ?? encryption.DefaultContentEncryptionAlgorithm;

        var encryptionKeys = clientKeysProvider.GetEncryptionKeys(clientInfo);
        JsonWebKey? encryptingCredentials;
        string keyEncryptionAlgorithm;
        if (encryption.KeyManagementAlgorithm is { } registered)
        {
            encryptingCredentials =
                await encryptionKeys.FirstOrDefaultAsync(
                    key => ClientEncryptionKey.Fits(key, registered, contentEncryptionAlgorithm))
                ?? ClientEncryptionKey.FromSecret(
                    clientInfo,
                    registered,
                    contentEncryptionAlgorithm,
                    (timeProvider ?? TimeProvider.System).GetUtcNow())
                ?? throw new ClientEncryptionKeyNotFoundException(clientInfo.ClientId, registered);
            keyEncryptionAlgorithm = registered;
        }
        else
        {
            encryptingCredentials = await encryptionKeys.FirstOrDefaultAsync();
            keyEncryptionAlgorithm =
                encryptingCredentials?.Algorithm ?? EncryptionAlgorithms.KeyManagement.RsaOaep256;
        }

        if (signingCredentials is null &&
            encryptingCredentials is not null &&
            encryption.UnsignedIsClaimsSet &&
            encryptor is not null)
        {
            return await encryptor.EncryptAsync(
                Encoding.UTF8.GetBytes(token.Payload.Json.ToJsonString()),
                encryptingCredentials,
                token.Header.Type,
                keyEncryptionAlgorithm,
                contentEncryptionAlgorithm);
        }

        return await jwtCreator.IssueAsync(
            token,
            signingCredentials,
            encryptingCredentials,
            keyEncryptionAlgorithm,
            contentEncryptionAlgorithm);
    }
}
