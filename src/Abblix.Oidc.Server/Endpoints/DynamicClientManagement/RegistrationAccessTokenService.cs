// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.DynamicClientManagement.Interfaces;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.Licensing;
using Abblix.Oidc.Server.Features.Tokens.Formatters;
using Microsoft.Extensions.Options;

namespace Abblix.Oidc.Server.Endpoints.DynamicClientManagement;

/// <summary>
/// Issues registration access tokens for managing registered clients per RFC 7592 Section 3.
/// </summary>
public class RegistrationAccessTokenService(
    IAuthServiceJwtFormatter serviceJwtFormatter,
    ITenantCatalog catalog,
    IOptions<OidcOptions> options) : IRegistrationAccessTokenService
{
    /// <summary>
    /// Issues a registration access token for a registered client.
    /// </summary>
    /// <param name="tenant">The tenant the token is issued at.</param>
    /// <param name="clientId">The unique identifier of the registered client.</param>
    /// <param name="issuedAt">The timestamp when the token is issued.</param>
    /// <param name="expiresIn">The optional duration after which the token expires.</param>
    /// <param name="tokenId">The identifier (jti) embedded in the token and bound to the client.</param>
    /// <returns>A task that results in the encoded registration access token.</returns>
    public Task<string> IssueTokenAsync(TenantDefinition tenant, string clientId, DateTimeOffset issuedAt, TimeSpan? expiresIn, string tokenId)
    {
        var signing = options.Value.ServiceTokens.RegistrationAccessToken.Signing;
        var issuer = LicenseChecker.CheckIssuer(tenant.IssuerAsWritten(), tenant, catalog);

        var token = new JsonWebToken
        {
            Header =
            {
                Type = JwtTypes.RegistrationAccessToken,
                Algorithm = signing.Algorithm,
                KeyId = signing.KeyId,
            },
            Payload =
            {
                // The jti binds the token: only the one stored on the client is accepted, so rotation invalidates
                // predecessors (RFC 7592 section 5).
                JwtId = tokenId,
                IssuedAt = issuedAt,
                NotBefore = issuedAt,
                ExpiresAt = issuedAt + expiresIn,

                Issuer = issuer,

                // This server is the audience, as the client never opens the token; which registration it concerns is the
                // subject's to say.
                Audiences = [issuer],
                Subject = clientId,
            },
        };

        // The client is named by its id alone here; a dynamically registered client is held to the tenant's
        // profile, which is what a null client resolves to
        return serviceJwtFormatter.FormatAsync(
            tenant,
            token,
            client: null,
            ServiceJwtEncryption.ForRegistrationAccessToken(options.Value));
    }
}
