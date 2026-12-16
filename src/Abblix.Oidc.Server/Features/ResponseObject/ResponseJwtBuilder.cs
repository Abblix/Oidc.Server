// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.Tokens.Formatters;
using Abblix.Utils;
using Microsoft.Extensions.Options;

namespace Abblix.Oidc.Server.Features.ResponseObject;

/// <summary>
/// Default <see cref="IResponseJwtBuilder"/>: builds the JARM
/// (<see href="https://openid.net/specs/oauth-v2-jarm-final.html">JWT Secured Authorization Response Mode</see>)
/// response JWT and hands it to <see cref="IClientJwtFormatter"/> for signing and - when the client registered an
/// encryption algorithm - encryption to the client's public key (a Nested JWT per JARM section 2.2).
/// </summary>
/// <param name="clientJwtFormatter">Signs and optionally encrypts the assembled JARM response JWT.</param>
/// <param name="timeProvider">Supplies the current time for the <c>iat</c>/<c>exp</c> claims.</param>
/// <param name="options">Supplies the JARM response-JWT lifetime (<c>exp</c> window).</param>
public class ResponseJwtBuilder(
    IClientJwtFormatter clientJwtFormatter,
    TimeProvider timeProvider,
    IOptions<OidcOptions> options) : IResponseJwtBuilder
{
    /// <inheritdoc />
    public async Task<Result<string, OidcError>> BuildAsync(
        TenantDefinition tenant,
        ClientInfo client,
        IReadOnlyList<(string name, string? value)> parameters)
    {
        var now = timeProvider.GetUtcNow();

        // No 'typ': JARM defines none, RFC 7519 section 5.1 makes it OPTIONAL, and only the client reads this response,
        // so there is no confusion to close. Do not add one without a registered JARM type and a threat.
        var token = new JsonWebToken
        {
            Header = { Algorithm = client.AuthorizationSignedResponseAlgorithm },
            Payload =
            {
                IssuedAt = now,
                ExpiresAt = now + options.Value.JwtAuthorizationResponseExpiresIn,
                Issuer = tenant.IssuerAsWritten(),
                Audiences = [client.ClientId],
            },
        };

        foreach (var (name, value) in parameters)
        {
            if (value != null)
                token.Payload[name] = value;
        }

        // JARM sections 2.2 and 3: encrypted only when authorization_encrypted_response_alg is registered, the content
        // encryption defaulting to A128CBC-HS256.
        return await clientJwtFormatter.FormatAsync(
            tenant,
            token,
            client,
            ClientJwtEncryption.ForJarm(client));
    }
}
