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
[Flags]
public enum ClientAssertionAudiences
{
    /// <summary>
    /// The issuer identifier alone, as a string. RFC 10070 section 4 has the authorization server "reject any JWT
    /// that does not contain its issuer identifier as its sole audience value".
    /// </summary>
    Issuer = 1 << 0,
}
