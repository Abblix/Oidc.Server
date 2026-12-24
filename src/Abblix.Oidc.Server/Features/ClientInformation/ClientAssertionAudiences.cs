// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

namespace Abblix.Oidc.Server.Features.ClientInformation;

/// <summary>
/// The values a client's authentication assertions may name as their audience, the <c>aud</c> claim of a
/// <c>private_key_jwt</c> or <c>client_secret_jwt</c> assertion.
/// </summary>
/// <remarks>
/// RFC 10070 section 4 makes the authorization server "reject any JWT that does not contain its issuer identifier as
/// its sole audience value", so every set holds <see cref="Issuer"/>, and one without it is refused at startup.
/// <see cref="TokenEndpoint"/> and <see cref="BackChannelAuthenticationEndpoint"/> each depart from that MUST for the
/// client granted them. Section 6 of the same RFC permits no such departure; it only warns that "some clients
/// implementing earlier versions may not interoperate with authorization servers that strictly enforce the updated
/// requirements", which is the reason a host may choose to grant one to a client that cannot change yet.
/// </remarks>
[Flags]
public enum ClientAssertionAudiences
{
    /// <summary>
    /// The issuer identifier, as a string, the form OpenID Connect Core 1.0 draft 36 section 9 requires of a client:
    /// "passed as a string, and not a single-element array".
    /// </summary>
    Issuer = 1 << 0,

    /// <summary>
    /// The token endpoint URL, as a string, as OpenID Connect Core 1.0 section 9 recommends: the path the
    /// endpoint is served at on the issuer identifier's scheme, host and port, written either as the issuer identifier
    /// writes them or normalized. Where <see cref="Common.Configuration.OidcOptions.Issuer"/> is not
    /// configured, the issuer identifier, and so this URL, follows the host of the request. For a server with a
    /// mutual-TLS address, the endpoint's alias is accepted too, which RFC 8705 section 5 has a client doing mutual TLS
    /// use in preference to the ordinary endpoint.
    /// </summary>
    /// <remarks>
    /// Granting it reopens, for this client, the audience confusion RFC 10070 closes, so it belongs to a client that
    /// cannot yet be changed and is removed when it is. A client held to FAPI 2.0 cannot use it: section 5.3.2.1 has
    /// the server "only accept its issuer identifier value ... as a string in the aud claim received in client
    /// authentication assertions".
    /// </remarks>
    TokenEndpoint = 1 << 1,

    /// <summary>
    /// The backchannel authentication endpoint URL, as a string, which CIBA Core 1.0 section 7.1 has the server accept:
    /// "the OP MUST accept its Issuer Identifier, Token Endpoint URL, or Backchannel Authentication Endpoint URL as
    /// values that identify it as an intended audience". Spelled as <see cref="TokenEndpoint"/> is, and accepted
    /// wherever the client authenticates, as the token endpoint URL is.
    /// </summary>
    /// <remarks>
    /// Granted by the host to a CIBA client that writes this URL, and removed when the client is changed. A client held
    /// to FAPI 2.0 cannot use it, for the reason <see cref="TokenEndpoint"/> gives.
    /// </remarks>
    BackChannelAuthenticationEndpoint = 1 << 3,
}
