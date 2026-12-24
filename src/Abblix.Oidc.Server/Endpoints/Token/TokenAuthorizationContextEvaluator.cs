// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.Tokens;
using System.Security.Cryptography;

using System.Buffers.Text;

namespace Abblix.Oidc.Server.Endpoints.Token;

/// <summary>
/// Default <see cref="ITokenAuthorizationContextEvaluator"/>: narrows the originally granted scope and
/// resource sets to the intersection with what the token request asks for (RFC 6749 §6 / RFC 8707 §2.2),
/// and, when the client authenticated via mTLS, derives the RFC 8705 §3 <c>cnf.x5t#S256</c> certificate
/// thumbprint to bind the issued tokens.
/// </summary>
public class TokenAuthorizationContextEvaluator : ITokenAuthorizationContextEvaluator
{
    /// <inheritdoc />
    public AuthorizationContext EvaluateAuthorizationContext(ValidTokenRequest request)
    {
        var authContext = request.AuthorizedGrant.Context;

        // Determine the effective scopes for the token request.
        var scope = authContext.Scope;
        if (scope is { Length: > 0 } && request.Scope is { Length: > 0 })
        {
            scope = scope
                .Intersect(from sd in request.Scope select sd.Scope, StringComparer.Ordinal)
                .ToArray();
        }

        // Determine the effective resources for the token request.
        var resources = authContext.Resources;
        if (resources is { Length: > 0 } && request.Resources is { Length: > 0 })
        {
            resources = resources
                .Intersect(from rd in request.Resources select rd.Resource)
                .ToArray();
        }

        // Return a new authorization context updated with the determined scopes and resources.
        // RFC 8705 section 4: the binding the request was held to is kept, never dropped or rebound. Without one, the
        // certificate presented now binds the token, else the token is unbound (section 3.4).
        var thumbprint = CertificateBoundAccessTokens.IsHeldToGrantCertificate(request.ClientInfo, request.Model.GrantType)
            ? authContext.CertificateSha256Thumbprint
            : null;
        if (thumbprint == null && request.ClientCertificate != null)
        {
            // RFC 8705 §3.4: tls_client_certificate_bound_access_tokens decouples certificate
            // binding from the authentication method - a client may authenticate with, say,
            // private_key_jwt over a mutual-TLS connection and still receive certificate-bound
            // tokens. The mTLS authentication methods keep their implicit binding.
            var authMethod = request.ClientInfo.TokenEndpointAuthMethod;
            if (authMethod == ClientAuthenticationMethods.SelfSignedTlsClientAuth
                || authMethod == ClientAuthenticationMethods.TlsClientAuth
                || request.ClientInfo.TlsClientCertificateBoundAccessTokens)
            {
                thumbprint = Base64Url.EncodeToString(SHA256.HashData(request.ClientCertificate.RawData));
            }
        }

        return authContext with
        {
            Scope = scope,
            Resources = resources,
            CertificateSha256Thumbprint = thumbprint,
            ProofKeyThumbprint = request.ProofKeyThumbprint,
        };
    }
}
