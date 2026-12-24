// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Runtime.CompilerServices;
using System.Text.Json.Nodes;
using Abblix.Jwt;
using Abblix.Oidc.Server.Features.Tokens;
using Abblix.Utils;

namespace Abblix.Oidc.Server.Features.UserAuthentication;

/// <summary>
/// Provides extension methods for <see cref="AuthSession"/>, facilitating the conversion
/// between authentication session information and JWT claims.
/// </summary>
public static class AuthSessionExtensions
{
    /// <summary>
    /// Claims the server decides: the dedicated properties of <see cref="AuthSession"/>, the claims the token services
    /// write, and the authorization's own (its key binding, authorization details, actor, nonce and requested claims).
    /// They are excluded when reading a token back into a session and never written from additional claims.
    /// </summary>
    /// <remarks>
    /// The grant identifier is deliberately absent: read back with the session of a presented refresh token, it reaches
    /// the access token issued at the refresh by a caller naming no family, and the token is refused once its grant is
    /// revoked.
    /// </remarks>
    private static readonly HashSet<string> StandardClaims = new(StringComparer.Ordinal)
    {
        JwtClaimTypes.Subject,
        JwtClaimTypes.SessionId,
        JwtClaimTypes.AuthenticationTime,
        JwtClaimTypes.AuthenticationMethodReferences,
        JwtClaimTypes.AuthContextClassRef,
        JwtClaimTypes.IdentityProvider,
        JwtClaimTypes.Email,
        JwtClaimTypes.EmailVerified,
        JwtClaimTypes.Issuer,
        JwtClaimTypes.Audience,
        JwtClaimTypes.ExpiresAt,
        JwtClaimTypes.IssuedAt,
        JwtClaimTypes.NotBefore,
        JwtClaimTypes.JwtId,
        JwtClaimTypes.Scope,
        JwtClaimTypes.ClientId,
        RefreshTokenResources.ClaimType,
        RefreshTokenResources.AudiencesClaimType,
        JwtClaimTypes.Nonce,
        JwtClaimTypes.RequestedClaims,
        IanaClaimTypes.Cnf,
        IanaClaimTypes.AuthorizationDetails,
        IanaClaimTypes.Act,
        IanaClaimTypes.MayAct,
    };

    /// <summary>
    /// Applies the values from an <see cref="AuthSession"/> object to a <see cref="JsonWebTokenPayload"/>,
    /// effectively transferring the authentication session information into JWT claims.
    /// </summary>
    /// <param name="authSession">The authentication session containing the user's authentication information.</param>
    /// <param name="payload">The JWT payload where the authentication session information will be applied as claims.</param>
    /// <remarks>
    /// This method transfers authentication session details into the JWT payload, including:
    /// - Subject, SessionId, AuthenticationTime, IdentityProvider, AuthContextClassRef, AuthenticationMethodReferences
    /// - Email and EmailVerified (when specified in the session)
    /// - Any additional custom claims from AdditionalClaims, except one named like a claim the server decides or like
    ///   a claim the payload already carries
    /// </remarks>
    public static void ApplyTo(this AuthSession authSession, JsonWebTokenPayload payload)
    {
        payload.Subject = authSession.Subject;
        payload.IdentityProvider = authSession.IdentityProvider;
        payload.SessionId = authSession.SessionId;
        payload.AuthenticationTime = authSession.AuthenticationTime;
        payload.AuthenticationMethodReferences = authSession.AuthenticationMethodReferences;
        payload.AuthContextClassRef = authSession.AuthContextClassRef;

        if (authSession.Email != null)
            payload.Email = authSession.Email;

        if (authSession.EmailVerified.HasValue)
            payload.EmailVerified = authSession.EmailVerified.Value;

        // Additional claims are the host's own, so a name the server or the token already uses is left as it stands
        if (authSession.AdditionalClaims != null)
        {
            foreach (var (claimType, jsonValue) in authSession.AdditionalClaims)
            {
                if (jsonValue == null || StandardClaims.Contains(claimType) || payload.Json.ContainsKey(claimType))
                    continue;

                payload[claimType] = Clone(jsonValue);
            }
        }
    }

    /// <summary>
    /// The session stating <paramref name="grantId"/> among its additional claims, or the session itself without one.
    /// </summary>
    internal static AuthSession WithGrantId(this AuthSession authSession, string? grantId)
    {
        if (grantId is null)
            return authSession;

        var additionalClaims = authSession.AdditionalClaims is { } claims
            ? (JsonObject)claims.DeepClone()
            : new JsonObject();

        additionalClaims[JwtClaimTypes.GrantId] = grantId;
        return authSession with { AdditionalClaims = additionalClaims };
    }

    /// <summary>
    /// Creates an <see cref="AuthSession"/> object from a collection of JWT claims present in a <see cref="JsonWebTokenPayload"/>.
    /// </summary>
    /// <param name="payload">The JWT payload containing claims that represent an authentication session.</param>
    /// <returns>An instance of <see cref="AuthSession"/> populated with information derived from the JWT claims.</returns>
    /// <remarks>
    /// This method allows for the reconstruction of an authentication session from the claims encoded in a JWT.
    /// It is particularly useful when processing JWTs to extract authentication and user session details.
    /// </remarks>
    public static AuthSession ToAuthSession(this JsonWebTokenPayload payload)
    {
        var authSession = new AuthSession(
            payload.Subject.NotNull(nameof(payload.Subject)),
            payload.SessionId.NotNull(nameof(payload.SessionId)),
            payload.AuthenticationTime.NotNull(nameof(payload.AuthenticationTime)),
            payload.IdentityProvider.NotNull(nameof(payload.IdentityProvider)))
        {
            AuthContextClassRef = payload.AuthContextClassRef,
            AuthenticationMethodReferences = payload.AuthenticationMethodReferences?.ToList(),
            Email = payload.Email,
            EmailVerified = payload.EmailVerified,
            AdditionalClaims = ExtractAdditionalClaims(payload),
        };

        return authSession;
    }

    /// <summary>
    /// Extracts additional claims from a JWT payload by excluding standard OIDC claims.
    /// </summary>
    /// <param name="payload">The JWT payload to extract claims from.</param>
    /// <returns>
    /// A <see cref="JsonObject"/> containing only non-standard claims with deep-cloned values,
    /// or null if no additional claims are present.
    /// </returns>
    /// <remarks>
    /// This method filters out standard claims defined in <see cref="StandardClaims"/> and creates
    /// deep clones of remaining claim values to prevent unintended modifications to the original payload.
    /// Uses lazy allocation - the JsonObject is only created when at least one additional claim is found.
    /// </remarks>
    private static JsonObject? ExtractAdditionalClaims(JsonWebTokenPayload payload)
    {
        JsonObject? additionalClaims = null;

        foreach (var (key, jsonNode) in payload.Json)
        {
            if (jsonNode is null || StandardClaims.Contains(key))
                continue;

            additionalClaims ??= new JsonObject();
            additionalClaims[key] = Clone(jsonNode);
        }

        return additionalClaims;
    }

    /// <summary>
    /// Creates a deep clone of a <see cref="JsonNode"/>.
    /// </summary>
    /// <param name="node">The JSON node to clone.</param>
    /// <returns>A deep clone of the input node.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static JsonNode Clone(JsonNode node)
    {
        return node.DeepClone();
    }
}
