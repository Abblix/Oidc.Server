// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ClientInformation;

namespace Abblix.Oidc.Server.Features.Tokens;

/// <summary>
/// Decides which clients are held to the certificate their grant is already bound to (RFC 8705 section 4).
/// </summary>
internal static class CertificateBoundAccessTokens
{
    /// <summary>
    /// Whether <paramref name="clientInfo"/> redeems a grant bound to a certificate only by presenting that certificate,
    /// which the issued tokens are then bound to.
    /// </summary>
    /// <remarks>
    /// A client authenticating with mutual TLS is not held to it: its authentication proves the certificate it uses now,
    /// and RFC 8705 section 7.1 has its refresh token bound "by way of the client ID". A token exchange holds every
    /// client, since the binding is that of the tokens exchanged.
    /// </remarks>
    /// <param name="clientInfo">The client redeeming the grant.</param>
    /// <param name="grantType">The grant type of the token request.</param>
    public static bool IsHeldToGrantCertificate(ClientInfo clientInfo, string? grantType)
        => grantType == GrantTypes.TokenExchange ||
           clientInfo.TokenEndpointAuthMethod
               is not (ClientAuthenticationMethods.TlsClientAuth or ClientAuthenticationMethods.SelfSignedTlsClientAuth);
}
