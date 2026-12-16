// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using Abblix.Jwt;
using Abblix.Oidc.Server.Model;
using Abblix.Utils;

namespace Abblix.Oidc.Server.Common;

/// <summary>
/// Provides extension methods for working with <see cref="AuthorizationContext"/> objects,
/// facilitating the conversion between authorization contexts and JWT claims.
/// </summary>
public static class AuthorizationContextExtensions
{
    private static readonly JsonSerializerOptions JsonSerializerOptions = new()
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    /// <summary>
    /// Names the given resource as the audience when the context names none, so a token says which party is
    /// meant to consume it rather than which one asked for it.
    /// </summary>
    /// <param name="context">The authorization context to complete.</param>
    /// <param name="defaultResource">The resource to fall back on, or <c>null</c> to leave the context alone.</param>
    /// <returns>The context, with the default resource applied where it was needed.</returns>
    /// <remarks>
    /// RFC 9068 Section 3: "If the request does not include a `resource` parameter, the authorization server
    /// MUST use a default resource indicator in the `aud` claim." With no default supplied the context is
    /// returned untouched and the audience later falls back to the issuer (see <see cref="ApplyTo"/>) - the
    /// behavior changes only where a host states the default, because that value is read by every resource
    /// server in the deployment.
    /// A context that already names a resource or an audience is returned unchanged: it says who the token is
    /// for, and this only fills a gap.
    /// </remarks>
    public static AuthorizationContext WithDefaultResource(
        this AuthorizationContext context,
        Uri? defaultResource)
    {
        if (defaultResource is null)
            return context;

        if (context.Resources is { Length: > 0 } || context.Audiences is { Length: > 0 })
            return context;

        return context with { Resources = [defaultResource] };
    }

    /// <summary>
    /// Applies the information from an <see cref="AuthorizationContext"/> to a <see cref="JsonWebTokenPayload"/>,
    /// converting the context into JWT claims.
    /// </summary>
    /// <param name="context">The <see cref="AuthorizationContext"/> containing authorization details.</param>
    /// <param name="payload">The JWT payload where the authorization context information will be applied as claims.</param>
    /// <remarks>
    /// This method is useful for embedding authorization details directly into a JWT, allowing for efficient transfer
    /// and validation of authorization information.
    /// </remarks>
    public static void ApplyTo(this AuthorizationContext context, JsonWebTokenPayload payload)
    {
        payload.ClientId = context.ClientId;
        payload.Scope = context.Scope;
        payload.Nonce = context.Nonce;

        // RFC 8707 resources precede RFC 8693 audiences. With neither, the audience is the issuer: RFC 9068 section 3
        // requires a default, and a resource server must refuse a client id in its place.
        var audienceParts = new List<string>();
        if (context.Resources is { Length: > 0 })
            audienceParts.AddRange(Array.ConvertAll(context.Resources, res => res.OriginalString));
        if (context.Audiences is { Length: > 0 })
            audienceParts.AddRange(context.Audiences);
        // The issuer is read off the payload, so callers set it first; a parameter would break the shipped signature.
        payload.Audiences = audienceParts.Count > 0
            ? audienceParts.ToArray()
            : [payload.Issuer.NotNull(nameof(payload.Issuer))];

        payload[OidcClaimTypes.RequestedClaims] = JsonSerializer.SerializeToNode(
            context.RequestedClaims,
            JsonSerializerOptions);

        // RFC 8705 and RFC 9449 bindings can coexist: cnf then carries x5t#S256 and jkt side by side.
        if (!string.IsNullOrWhiteSpace(context.CertificateSha256Thumbprint) ||
            !string.IsNullOrWhiteSpace(context.ProofKeyThumbprint))
        {
            payload.Confirmation = new JsonWebTokenConfirmation
            {
                CertificateSha256Thumbprint = context.CertificateSha256Thumbprint,
                JwkThumbprint = context.ProofKeyThumbprint,
            };
        }

        // RFC 9396 section 9 lets the AS include authorization_details; the JsonArray is cloned byte-exact, member
        // order included.
        if (context.AuthorizationDetails is { Count: > 0 })
        {
            payload.Json[IanaClaimTypes.AuthorizationDetails] = context.AuthorizationDetails.DeepClone();
        }

        // RFC 8693 section 4.1: emit the act claim for delegation tokens. Nested act chains live in
        // the JsonObject's act member -- preserved byte-exact via DeepClone.
        if (context.Actor is not null)
        {
            payload.Json[IanaClaimTypes.Act] = context.Actor.DeepClone();
        }
    }

    /// <summary>
    /// Creates an <see cref="AuthorizationContext"/> from a <see cref="JsonWebTokenPayload"/>,
    /// converting JWT claims back into an authorization context.
    /// </summary>
    /// <param name="payload">The JWT payload containing claims that represent an authorization context.</param>
    /// <returns>An instance of <see cref="AuthorizationContext"/> populated with information derived from
    /// the JWT claims.</returns>
    /// <remarks>
    /// This method facilitates the extraction of authorization details from JWT claims,
    /// reconstructing an <see cref="AuthorizationContext"/> for further processing or validation.
    /// </remarks>
    public static AuthorizationContext ToAuthorizationContext(this JsonWebTokenPayload payload)
    {
        var audiences = payload.Audiences.ToArray();

        // A lone audience naming this server is the write side's fallback, not a requested resource: reading it back
        // would narrow a refresh. The client id is matched too, as older tokens carry it there.
        Uri[]? resources = null;
        if (audiences.Length != 1 || (audiences[0] != payload.Issuer && audiences[0] != payload.ClientId))
        {
            resources = audiences
                .Select(aud => Uri.TryCreate(aud, UriKind.Absolute, out var uri) ? uri : null)
                .OfType<Uri>()
                .ToArray();
        }

        var cnf = payload.Confirmation;

        return new AuthorizationContext(
            payload.ClientId.NotNull(IanaClaimTypes.ClientId),
            payload.Scope.NotNull(IanaClaimTypes.Scope).ToArray(),
            payload[OidcClaimTypes.RequestedClaims].Deserialize<RequestedClaims>(JsonSerializerOptions),
            resources)
        {
            Nonce = payload.Nonce,
            CertificateSha256Thumbprint = cnf?.CertificateSha256Thumbprint,
            ProofKeyThumbprint = cnf?.JwkThumbprint,
            AuthorizationDetails = payload.Json[IanaClaimTypes.AuthorizationDetails] is JsonArray raw
                ? (JsonArray)raw.DeepClone()
                : null,
            Actor = payload.Json[IanaClaimTypes.Act] is JsonObject act
                ? (JsonObject)act.DeepClone()
                : null,
        };
    }
}
