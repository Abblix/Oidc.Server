// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net.Mime;
using System.Text.Json.Nodes;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Issuer;
using Abblix.Oidc.Server.Features.Tokens.Formatters;
using Abblix.Utils;

namespace Abblix.Oidc.Server.Features.ResponseObject;

/// <summary>
/// Default <see cref="IIntrospectionResponseJwtBuilder"/>: assembles the RFC 9701 section 5 JWT and hands it to
/// <see cref="IClientJwtFormatter"/> for signing and, where the resource server registered
/// <c>introspection_encrypted_response_alg</c>, encryption under it (a Nested JWT).
/// </summary>
/// <param name="clientJwtFormatter">Signs and optionally encrypts the assembled JWT.</param>
/// <param name="timeProvider">Supplies the current time for the <c>iat</c> claim.</param>
/// <param name="issuerProvider">Supplies the issuer identifier placed in the <c>iss</c> claim.</param>
public class IntrospectionResponseJwtBuilder(
    IClientJwtFormatter clientJwtFormatter,
    TimeProvider timeProvider,
    IIssuerProvider issuerProvider) : IIntrospectionResponseJwtBuilder
{
    /// <inheritdoc />
    public async Task<Result<string, OidcError>> BuildAsync(
        ClientInfo client,
        JsonObject introspectionResponse)
    {
        var token = new JsonWebToken
        {
            Header =
            {
                // RFC 9701 section 5: the JWT typ "token-introspection+jwt"
                Type = JsonWebTokenTypes.TokenIntrospection,

                // RFC 9701 section 6: "The default, if omitted, is RS256"
                Algorithm = client.IntrospectionSignedResponseAlgorithm is SigningAlgorithms.None
                    ? SigningAlgorithms.RS256
                    : client.IntrospectionSignedResponseAlgorithm,
            },
            Payload =
            {
                // RFC 9701 section 5: iss, aud and iat MUST be included; sub and exp SHOULD NOT be
                IssuedAt = timeProvider.GetUtcNow(),
                Issuer = issuerProvider.GetIssuer(),
                Audiences = [client.ClientId],

                // The object is cloned because it is otherwise still parented to the introspected token's payload
                [IanaClaimTypes.TokenIntrospection] = introspectionResponse.DeepClone(),
            },
        };

        try
        {
            return await clientJwtFormatter.FormatAsync(token, client, ClientJwtEncryption.ForIntrospection(client));
        }
        catch (ClientJwtRefusedException refused)
        {
            // With no signing key this is a representation the server cannot supply (RFC 9110 section 15.5.7), so the
            // adapter answers with JSON where the caller accepts it
            return refused.Refusal.Cause switch
            {
                ClientJwtRefusalCause.NoSigningKey => new NotAcceptableError(
                    $"No signing key of this server produces the algorithm a JWT introspection response for the client " +
                    $"{client.ClientId} is signed with; the response is available as " +
                    MediaTypeNames.Application.Json),
                _ => refused.Refusal,
            };
        }
    }
}
