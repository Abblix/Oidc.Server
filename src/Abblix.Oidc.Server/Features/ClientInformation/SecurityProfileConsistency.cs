// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;

namespace Abblix.Oidc.Server.Features.ClientInformation;

/// <summary>
/// Checks whether a client's configuration can actually satisfy the profile it selects, so a
/// contradiction surfaces loudly at registration or startup instead of as a per-request rejection
/// the operator has to reverse-engineer. The runtime validators already tighten a request to the
/// profile; this is the fail-loud companion that catches static configuration that can never produce
/// a conformant flow in the first place.
/// </summary>
public static class SecurityProfileConsistency
{
    /// <summary>
    /// Returns the human-readable violations that prevent a client with the given registered response
    /// types from satisfying the effective profile, or an empty list when the configuration is
    /// self-consistent. The check operates on response types because that is the one part of a FAPI
    /// client the profile cannot silently fix at request time: a client that never permits the
    /// authorization-code response type, or that permits an implicit/hybrid one, is misconfigured
    /// rather than merely tightened.
    /// </summary>
    /// <param name="allowedResponseTypes">The response-type combinations the client is registered for.</param>
    /// <param name="tokenEndpointAuthMethod">How the client authenticates at the token endpoint.</param>
    /// <param name="requirements">The control bundle the client is held to, floor included.</param>
    /// <remarks>
    /// The BUNDLE rather than a profile name, because a client is held to the deployment's profile
    /// tightened by its own and no enum value names that combination. Taking a name here would put
    /// the resolution inside this method, where it would silently undo whichever floor its caller
    /// had just applied - and the two controls below are the ones nothing else enforces, so the
    /// gap would show up as a client authenticating with a shared secret under a profile that
    /// admits no such client.
    /// </remarks>
    public static IReadOnlyList<string> FindViolations(
        IReadOnlyList<string[]> allowedResponseTypes,
        string tokenEndpointAuthMethod,
        SecurityProfileRequirements requirements)
    {
        var violations = new List<string>(
            FindAuthenticationMethodViolations(tokenEndpointAuthMethod, requirements));

        if (!requirements.RequireCodeResponseTypeOnly)
            return violations;

        // A single-element "code" entry, matched case-insensitively to stay consistent with the
        // token-bearing check below (both ultimately use HasFlag's OrdinalIgnoreCase comparison).
        var allowsCode = allowedResponseTypes.Any(
            responseType => responseType is { Length: 1 } && responseType.HasFlag(ResponseTypes.Code));
        if (!allowsCode)
        {
            violations.Add(
                "the FAPI 2.0 Security Profile requires the authorization-code response type, " +
                "but the client does not allow it");
        }

        if (allowedResponseTypes.Any(responseType => responseType.ReturnsTokenFromAuthorization()))
        {
            violations.Add(
                "the FAPI 2.0 Security Profile forbids implicit and hybrid response types, " +
                "but the client allows a response type that returns a token from the authorization endpoint");
        }

        return violations;
    }

    /// <summary>
    /// Names what the profile refuses in a client authenticating with <paramref name="tokenEndpointAuthMethod"/>, or
    /// nothing: the profile binds every client of a deployment held to it, so a method named here is one no such
    /// client authenticates with.
    /// </summary>
    /// <param name="tokenEndpointAuthMethod">How the client authenticates at the token endpoint.</param>
    /// <param name="requirements">The control bundle the client is held to, floor included.</param>
    public static IReadOnlyList<string> FindAuthenticationMethodViolations(
        string tokenEndpointAuthMethod,
        SecurityProfileRequirements requirements)
    {
        var violations = new List<string>();

        // RFC 6749 draws the line at whether the client can hold a credential at all, and the
        // registered authentication method is where that shows: a client authenticating with
        // nothing IS the public client the profile excludes.
        if (requirements.RequireConfidentialClient &&
            tokenEndpointAuthMethod == ClientAuthenticationMethods.None)
        {
            violations.Add(
                "the FAPI 2.0 Security Profile admits confidential clients only, " +
                "but the client authenticates with none at the token endpoint");
        }

        // Both surviving methods prove possession of a key. Every other method the server offers
        // proves possession of a shared secret, which is what the profile removes.
        if (requirements.RequireKeyBasedClientAuthentication &&
            !KeyBasedAuthenticationMethods.Contains(tokenEndpointAuthMethod))
        {
            violations.Add(
                "the FAPI 2.0 Security Profile requires client authentication by mutual TLS or a " +
                $"private key JWT, but the client uses {tokenEndpointAuthMethod}");
        }

        return violations;
    }

    /// <summary>
    /// Names a CIBA token delivery mode the profile refuses, or nothing. FAPI 2.0 Security Profile section 5.3.2.1
    /// has the server "only issue sender-constrained access tokens", and a push mode client is handed its tokens in
    /// a request this server sends to it (CIBA Core 1.0 section 10.3.1), with no DPoP proof and no client
    /// certificate of a token request to bind them to.
    /// </summary>
    /// <param name="backChannelTokenDeliveryMode">The token delivery mode the client is configured or registers for,
    /// null where it uses no CIBA.</param>
    /// <param name="requirements">The control bundle the client is held to, floor included.</param>
    public static IReadOnlyList<string> FindTokenDeliveryViolations(
        string? backChannelTokenDeliveryMode,
        SecurityProfileRequirements requirements)
        => requirements.RequireSenderConstrainedTokens &&
           backChannelTokenDeliveryMode == BackchannelTokenDeliveryModes.Push
            ? ["the client's security profile issues sender-constrained access tokens only, but the client is " +
               "registered for the CIBA push mode, which delivers them to the client unbound"]
            : [];

    /// <summary>
    /// The client authentication methods that prove possession of a key rather than of a shared
    /// secret: mutual TLS in both its forms (RFC 8705 section 2) and the private key JWT assertion
    /// (OpenID Connect Core section 9).
    /// </summary>
    private static readonly string[] KeyBasedAuthenticationMethods =
    [
        ClientAuthenticationMethods.TlsClientAuth,
        ClientAuthenticationMethods.SelfSignedTlsClientAuth,
        ClientAuthenticationMethods.PrivateKeyJwt,
    ];
}
