// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Tokens.Validation;

namespace Abblix.Oidc.Server.Features.RequestObject;

/// <summary>
/// What the header of a validated request object has to say: that it is a request object, and that it is signed when
/// its client committed to signing them.
/// </summary>
internal static class RequestObjectHeaderRules
{
    /// <summary>
    /// Why the validated request object is refused for its header, or null when it is not.
    /// </summary>
    /// <param name="token">The validated request object.</param>
    /// <param name="client">The client the request object speaks for.</param>
    /// <param name="profile">The controls that client is held to.</param>
    public static string? WhyRefused(JsonWebToken token, ClientInfo client, SecurityProfileRequirements profile)
    {
        // RFC 9101 section 4 lets clients send application/jwt, so only a type named for another purpose is refused
        // (RFC 8725 section 3.11); the client signs it, so any type is within its reach.
        var tokenType = token.Header.Type;
        if (!JwtTypes.IsPermitted(tokenType, JsonWebTokenTypes.RequestObject))
            return $"A token of type '{tokenType}' cannot be used as a request object";

        // RFC 9101 section 10.5: an unsigned object passes the structural check but breaks the client's commitment to
        // sign, which a profile requiring signed objects makes too (FAPI 1.0 Part 2 section 5.2.2).
        if ((client.RequireSignedRequestObject || profile.RequireSignedRequestObject) && UnsecuredToken.Is(token))
            return "The client is required to sign its request objects";

        return null;
    }
}
