// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.JwtBearer;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.UserAuthentication;

namespace Abblix.Oidc.Server.Features.UserInfo;

/// <summary>
/// Asks the host's <see cref="IUserInfoProvider"/> whether tokens may still be issued for the end user of a session,
/// which it denies by answering null.
/// </summary>
/// <param name="userInfoProvider">The host's provider. With none, or with the library's stand-in for one, nobody can
/// be asked and nobody is refused.</param>
/// <param name="issuerProvider">Tells which identity providers are trusted for JWT Bearer assertions.</param>
internal sealed class KnownUserCheck(
    IUserInfoProvider? userInfoProvider,
    IJwtBearerIssuerProvider? issuerProvider = null)
{
    private static readonly string[] SubjectOnly = [IanaClaimTypes.Sub];

    /// <summary>
    /// Whether the host refuses tokens for the end user <paramref name="authSession"/> belongs to.
    /// </summary>
    /// <param name="tenant">The tenant the tokens are issued at.</param>
    /// <param name="authSession">The session the tokens are issued from.</param>
    /// <param name="grantType">The grant type redeemed at the token endpoint, or null at the authorization endpoint.
    /// </param>
    public async Task<bool> IsRefusedAsync(TenantDefinition tenant, AuthSession authSession, string? grantType)
    {
        if (userInfoProvider is null or NoUserInfoProvider ||
            ClientCredentialsSession.IsClientItself(authSession.IdentityProvider) ||
            await IsVouchedForByAssertionIssuerAsync(tenant, authSession, grantType))
        {
            return false;
        }

        return await userInfoProvider.GetUserInfoAsync(tenant, authSession, SubjectOnly) is null;
    }

    /// <summary>
    /// Whether the subject comes from a JWT Bearer assertion (RFC 7523), directly or through a token issued for one:
    /// its trusted issuer vouches for it, and the host may never have heard of it.
    /// </summary>
    /// <remarks>
    /// The grant names the assertion's issuer as the session's identity provider, and a refresh or an exchange carries
    /// that on. A session the host opened itself under the name of the same trusted issuer reads alike there.
    /// </remarks>
    private async Task<bool> IsVouchedForByAssertionIssuerAsync(
        TenantDefinition tenant, AuthSession authSession, string? grantType)
        => grantType switch
        {
            GrantTypes.JwtBearer => true,

            // Only an absolute URI can name a trusted issuer, and the provider logs any other name as a fault
            GrantTypes.RefreshToken or GrantTypes.TokenExchange =>
                issuerProvider is not null &&
                Uri.IsWellFormedUriString(authSession.IdentityProvider, UriKind.Absolute) &&
                await issuerProvider.GetTrustedIssuerAsync(tenant, authSession.IdentityProvider) is not null,

            _ => false,
        };
}
