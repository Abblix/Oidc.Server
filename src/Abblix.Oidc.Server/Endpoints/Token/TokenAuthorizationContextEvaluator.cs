// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Endpoints.Token.Validation;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.Tokens;
using System.Security.Cryptography;

using System.Buffers.Text;

namespace Abblix.Oidc.Server.Endpoints.Token;

/// <summary>
/// Default <see cref="ITokenAuthorizationContextEvaluator"/>: narrows the originally granted scope and
/// resource sets to the intersection with what the token request asks for (RFC 6749 section 6 / RFC 8707 section 2.2),
/// save the scope of a device code or a backchannel request, whose redemption defines none; and, for a client
/// registered for certificate-bound access tokens or held to a profile issuing no other, derives the RFC 8705
/// section 3 <c>cnf.x5t#S256</c> thumbprint of the certificate presented over mutual TLS to bind the issued tokens.
/// </summary>
public class TokenAuthorizationContextEvaluator : ITokenAuthorizationContextEvaluator
{
    /// <inheritdoc />
    public AuthorizationContext EvaluateAuthorizationContext(TenantDefinition tenant, ValidTokenRequest request)
    {
        var authContext = request.AuthorizedGrant.Context;

        var scope = TokenRequestScope.Narrow(
            authContext.Scope,
            TokenRequestScope.ServedFor(request));

        var resources = TokenRequestResources.SpokenFor(
            authContext.Resources,
            from definition in request.Resources select definition.Resource);

        // RFC 8705 section 4: the binding the request was held to is kept, never dropped or rebound. Without one, the
        // certificate presented now binds the token, else the token is unbound (section 3.4).
        var thumbprint = CertificateBoundAccessTokens.IsHeldToGrantCertificate(request.ClientInfo, request.Model.GrantType)
            ? authContext.CertificateSha256Thumbprint
            : null;
        if (thumbprint == null &&
            request.ClientCertificate != null &&
            CertificateBoundAccessTokens.AreIssuedTo(
                request.ClientInfo,
                SecurityProfileRequirements.For(request.ClientInfo, tenant.DefaultSecurityProfile)))
        {
            thumbprint = Base64Url.EncodeToString(SHA256.HashData(request.ClientCertificate.RawData));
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
