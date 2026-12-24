// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Text.Json.Nodes;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Utils;

namespace Abblix.Oidc.Server.Features.Tokens.Formatters;

/// <summary>
/// Builds the JWT a client is answered with at the UserInfo and introspection endpoints, or the error it is answered
/// with instead where it has no key the JWT can be encrypted to.
/// </summary>
public static class ClientJwtFormatterExtensions
{
    /// <summary>
    /// Builds the UserInfo response of OpenID Connect Core 1.0 section 5.3.2 as a JWT.
    /// </summary>
    /// <param name="formatter">Signs and encrypts the JWT.</param>
    /// <param name="clientInfo">The client the response is for, whose metadata names the algorithms.</param>
    /// <param name="user">The claims about the end user.</param>
    /// <param name="issuer">The issuer of the response.</param>
    /// <param name="issuedAt">The moment the response is issued.</param>
    /// <param name="options">The server's options, which name the default content encryption algorithm.</param>
    /// <returns>A task that returns the encoded JWT, or <c>invalid_token</c>.</returns>
    public static Task<Result<string, OidcError>> FormatUserInfoAsync(
        this IClientJwtFormatter formatter,
        ClientInfo clientInfo,
        JsonObject user,
        string issuer,
        DateTimeOffset issuedAt,
        OidcOptions options)
    {
        var token = new JsonWebToken
        {
            Header = { Algorithm = clientInfo.UserInfoSignedResponseAlgorithm },
            Payload = new JsonWebTokenPayload(user)
            {
                Issuer = issuer,
                IssuedAt = issuedAt,
                Audiences = [clientInfo.ClientId],
            },
        };

        return formatter.TryFormatAsync(
            token, clientInfo, ClientJwtEncryption.ForUserInfo(clientInfo, options), ErrorCodes.InvalidToken);
    }

    /// <summary>
    /// Builds the introspection response of RFC 9701 section 5.
    /// </summary>
    /// <param name="formatter">Signs and encrypts the JWT.</param>
    /// <param name="clientInfo">The client that asked, whose metadata names the algorithms.</param>
    /// <param name="introspectionResponse">The RFC 7662 response the JWT carries.</param>
    /// <param name="issuer">The issuer of the response.</param>
    /// <param name="issuedAt">The moment the response is issued.</param>
    /// <param name="options">The server's options, which name the default content encryption algorithm.</param>
    /// <returns>A task that returns the encoded JWT, or <c>unauthorized_client</c>.</returns>
    public static Task<Result<string, OidcError>> FormatIntrospectionAsync(
        this IClientJwtFormatter formatter,
        ClientInfo clientInfo,
        JsonObject introspectionResponse,
        string issuer,
        DateTimeOffset issuedAt,
        OidcOptions options)
    {
        var token = new JsonWebToken
        {
            Header =
            {
                Type = JsonWebTokenTypes.TokenIntrospection,

                // RFC 9701 section 6: "The default, if omitted, is RS256"
                Algorithm = clientInfo.IntrospectionSignedResponseAlgorithm is SigningAlgorithms.None
                    ? SigningAlgorithms.RS256
                    : clientInfo.IntrospectionSignedResponseAlgorithm,
            },
            Payload =
            {
                IssuedAt = issuedAt,
                Issuer = issuer,
                Audiences = [clientInfo.ClientId],

                // Cloned because the object is otherwise still parented to the introspected token's payload
                [IanaClaimTypes.TokenIntrospection] = introspectionResponse.DeepClone(),
            },
        };

        // Not invalid_client (RFC 6749 section 5.2): the client is who it says, and the response it asked to have
        // encrypted cannot be sent to it
        return formatter.TryFormatAsync(
            token,
            clientInfo,
            ClientJwtEncryption.ForIntrospection(clientInfo, options),
            ErrorCodes.UnauthorizedClient);
    }

    private static async Task<Result<string, OidcError>> TryFormatAsync(
        this IClientJwtFormatter formatter,
        JsonWebToken token,
        ClientInfo clientInfo,
        ClientJwtEncryption encryption,
        string refusal)
    {
        try
        {
            return await formatter.FormatAsync(token, clientInfo, encryption);
        }
        catch (ClientEncryptionKeyNotFoundException exception)
        {
            return new OidcError(refusal, exception.Message);
        }
    }
}
