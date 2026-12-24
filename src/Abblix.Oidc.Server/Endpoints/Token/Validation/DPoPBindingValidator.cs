// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Buffers.Text;
using System.Security.Cryptography;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.Tokens;
using Microsoft.Extensions.Logging;

namespace Abblix.Oidc.Server.Endpoints.Token.Validation;

/// <summary>
/// Holds a token request to the key or certificate its grant is bound to: the dpop_jkt committed at the authorization
/// request (RFC 9449 section 10), the key of a public client's refresh token (RFC 9449 section 5), the certificate a
/// certificate-bound grant was issued to (RFC 8705 section 4), and at a token exchange those of the tokens exchanged.
/// </summary>
/// <remarks>
/// Runs AFTER <see cref="AuthorizationGrantValidator"/>, since every check here reads the grant it resolves,
/// and after <see cref="DPoPTokenEndpointValidator"/>, whose validated proof key it compares. What a grant is
/// redeemed with is spent only once tokens are issued, so a request refused here leaves it for one presenting the
/// key or the certificate the grant was bound to.
/// </remarks>
public partial class DPoPBindingValidator(ILogger<DPoPBindingValidator> logger) : ITokenContextValidator
{
    /// <inheritdoc/>
    public Task<OidcError?> ValidateAsync(TenantDefinition tenant, TokenValidationContext context, CancellationToken cancellationToken)
    {
        if (ValidateCertificateBinding(context) is { } certificateError)
            return Task.FromResult<OidcError?>(certificateError);

        var committed = context.AuthorizedGrant.Context.ProofKeyThumbprint;

        return Task.FromResult(context.ProofKeyThumbprint is { } presented
            ? ValidatePresentedKey(committed, presented)
            : ValidateMissingProof(committed));
    }

    /// <summary>
    /// RFC 8705 section 4: a grant issued with a certificate-bound token is redeemed (e.g. on refresh) by
    /// re-presenting the same certificate, by the clients
    /// <see cref="CertificateBoundAccessTokens.IsHeldToGrantCertificate"/> names.
    /// </summary>
    private static OidcError? ValidateCertificateBinding(TokenValidationContext context)
    {
        var committedCertThumbprint = context.AuthorizedGrant.Context.CertificateSha256Thumbprint;
        if (committedCertThumbprint is null ||
            !CertificateBoundAccessTokens.IsHeldToGrantCertificate(context.ClientInfo, context.Request.GrantType))
        {
            return null;
        }

        var presentedCertThumbprint = context is { ClientRequest.ClientCertificate: { } certificate }
            ? Base64Url.EncodeToString(SHA256.HashData(certificate.RawData))
            : null;

        return string.Equals(presentedCertThumbprint, committedCertThumbprint, StringComparison.Ordinal)
            ? null
            : new OidcError(
                ErrorCodes.InvalidGrant,
                "The grant is bound to a client certificate that was not presented on this request.");
    }

    /// <summary>
    /// A proof whose key is not the one the grant is bound to is refused.
    /// </summary>
    private OidcError? ValidatePresentedKey(string? committed, string presented)
    {
        if (committed is null || committed == presented)
            return null;

        LogProofKeyMismatch(committed, presented);
        return new OidcError(
            ErrorCodes.InvalidDPoPProof,
            "The key of the DPoP proof is not the one the grant is bound to.");
    }

    /// <summary>
    /// A request that carried no DPoP proof is refused when the grant is bound to a key.
    /// </summary>
    private OidcError? ValidateMissingProof(string? committed)
    {
        if (committed is null)
            return null;

        LogProofRequiredButMissing("the grant is bound to a key");
        return new OidcError(
            ErrorCodes.InvalidDPoPProof,
            "The grant is bound to a DPoP key, and no proof of that key was presented.");
    }
}
