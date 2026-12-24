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
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.DPoP;
using Abblix.Oidc.Server.Features.Nonces;
using Abblix.Oidc.Server.Features.Tokens;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Abblix.Oidc.Server.Endpoints.Token.Validation;

/// <summary>
/// Token-endpoint enforcement of RFC 9449 DPoP: validates the proof JWT carried on the
/// inbound <c>DPoP</c> header against the request's method+URI, runs the layered
/// nonce-policy if the deployment requires it, and stashes the proof's JWK thumbprint on
/// the validation context so the processor can bind <c>cnf.jkt</c> onto the issued access
/// token.
/// </summary>
/// <remarks>
/// Sits AFTER <see cref="ClientValidator"/> in the composite - that ordering is
/// load-bearing because this step reads <see cref="TokenValidationContext.ClientInfo"/>
/// to decide whether DPoP is mandatory (<see cref="ClientInfo.RequireDPoP"/>)
/// or opportunistic. When the client opts in but the proof is missing, the request is
/// rejected with <c>invalid_dpop_proof</c>; when the client does not opt in, a missing
/// proof is silently accepted (Bearer token issued downstream) and a present-and-valid
/// proof still binds the token (RFC 9449 §5.2 server-side opportunistic binding).
/// </remarks>
public partial class DPoPTokenEndpointValidator(
    ILogger<DPoPTokenEndpointValidator> logger,
    IProofValidator proofValidator,
    INonceService nonceService,
    IOptionsMonitor<OidcOptions> options) : DPoPNonceValidator(nonceService), ITokenContextValidator
{
    /// <inheritdoc/>
    public async Task<OidcError?> ValidateAsync(TokenValidationContext context, CancellationToken cancellationToken)
    {
        if (ValidateCertificateBinding(context) is { } certificateError)
            return certificateError;

        var committed = context.AuthorizedGrant.Context.ProofKeyThumbprint;

        return context.ClientRequest is { DPoPProof: { } proofJwt }
            ? await ValidatePresentedProofAsync(context, proofJwt, committed)
            : ValidateMissingProof(context, committed);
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
    /// Decides whether a request that carried no DPoP proof is acceptable: rejected when the client
    /// mandates DPoP (RFC 9449 section 5.2), when a sender-constraining security profile is unmet, or when
    /// the grant is bound to a key; otherwise a Bearer token is allowed.
    /// </summary>
    private OidcError? ValidateMissingProof(TokenValidationContext context, string? committed)
    {
        // The per-client dpop_bound_access_tokens flag (RFC 9449 §5.2) mandates DPoP specifically, so
        // an mTLS-bound token does not satisfy it and a missing proof is rejected outright.
        if (context.ClientInfo.RequireDPoP)
        {
            LogProofRequiredButMissing("client policy");
            return new OidcError(
                ErrorCodes.InvalidDPoPProof,
                "DPoP proof is required for this client.");
        }

        // A high-assurance profile (FAPI 2.0) requires a sender-constrained token, satisfied by either a
        // DPoP proof or a certificate-bound token over mutual TLS (RFC 8705 §3). With the proof absent, the
        // requirement is met only when the token will be certificate-bound. In any other case neither
        // mechanism applies and the profile is not satisfied. The profile tightens, and the granular
        // RequireDPoP toggle cannot weaken it.
        if (SecurityProfileRequirements
                .For(context.ClientInfo, options.CurrentValue.DefaultSecurityProfile)
                .RequireSenderConstrainedTokens &&
            !WillIssueCertificateBoundToken(context))
        {
            // A client whose tokens are certificate-bound gets here only without a certificate - calling the token
            // endpoint outside mtls_endpoint_aliases (RFC 8705 section 5), say - so what it lacks is the certificate
            if (context.ClientInfo.TlsClientCertificateBoundAccessTokens)
            {
                return CertificateMissing(
                    "The security profile requires a sender-constrained token: present a DPoP proof, or");
            }

            LogProofRequiredButMissing("security profile");
            return new OidcError(
                ErrorCodes.InvalidDPoPProof,
                "The security profile requires a sender-constrained token: " +
                "present a DPoP proof, or a client certificate as a client registered for " +
                "certificate-bound access tokens.");
        }

        if (committed is not null)
        {
            LogProofRequiredButMissing("the grant is bound to a key");
            return new OidcError(
                ErrorCodes.InvalidDPoPProof,
                "The grant is bound to a DPoP key, and no proof of that key was presented.");
        }

        return null;
    }

    /// <summary>
    /// The refusal of a request presenting no proof and no certificate from a client whose tokens are
    /// certificate-bound, under a profile requiring sender-constrained tokens. RFC 8705 section 3.4 leaves it to the
    /// server "whether to return an error or issue an unbound token" and names no code, and the profile rules out the
    /// second. The code, invalid_client, follows RFC 8705 section 2's answer to a missing certificate;
    /// <paramref name="requirement"/> states what else the profile accepts, a DPoP proof under FAPI 2.0.
    /// </summary>
    private OidcError CertificateMissing(string requirement)
    {
        LogCertificateRequiredButMissing();
        return new OidcError(
            ErrorCodes.InvalidClient,
            requirement + " present the client certificate over mutual TLS, at the token endpoint of " +
            "mtls_endpoint_aliases when the server publishes one.");
    }

    /// <summary>
    /// Validates a presented DPoP proof (RFC 9449): signature/binding via <see cref="IProofValidator"/>,
    /// the match with the key the grant is bound to, and the nonce policy, then stashes the proof-key thumbprint so the
    /// processor can bind cnf.jkt onto the issued token.
    /// </summary>
    private async Task<OidcError?> ValidatePresentedProofAsync(
        TokenValidationContext context, string proofJwt, string? committed)
    {
        var proofResult = await proofValidator.ValidateAsync(proofJwt);

        if (proofResult.TryGetFailure(out var proofError))
        {
            LogProofRejected(proofError.Reason);
            return new OidcError(
                ErrorCodes.InvalidDPoPProof,
                $"DPoP proof rejected ({proofError.Reason}).");
        }

        var proof = proofResult.GetSuccess();

        if (committed is not null && committed != proof.ProofKeyThumbprint)
        {
            LogProofKeyMismatch(committed, proof.ProofKeyThumbprint);
            return new OidcError(
                ErrorCodes.InvalidDPoPProof,
                "The key of the DPoP proof is not the one the grant is bound to.");
        }

        if (options.CurrentValue.DPoP.Nonce.RequireAtTokenEndpoint)
        {
            var nonceError = await EnforceNonceAsync(proof);
            if (nonceError is not null)
                return nonceError;
        }

        context.ProofKeyThumbprint = proof.ProofKeyThumbprint;
        return null;
    }

    /// <summary>
    /// Whether the client authenticates with mutual TLS (<c>tls_client_auth</c> /
    /// <c>self_signed_tls_client_auth</c>).
    /// </summary>
    private static bool AuthenticatesByMutualTls(ClientInfo clientInfo)
        => clientInfo.TokenEndpointAuthMethod
            is ClientAuthenticationMethods.TlsClientAuth
            or ClientAuthenticationMethods.SelfSignedTlsClientAuth;

    /// <summary>
    /// Whether the access token about to be issued will be certificate-bound (RFC 8705 §3), and
    /// therefore sender-constrained via mutual TLS rather than DPoP. Mirrors the binding decision in
    /// TokenAuthorizationContextEvaluator: a binding the grant already carries (e.g. on refresh), or a
    /// certificate presented by a client that authenticates with mTLS or has opted into
    /// certificate-bound tokens. Used to credit the mTLS mechanism when a security profile requires a
    /// sender-constrained token but the client presents no DPoP proof.
    /// </summary>
    private static bool WillIssueCertificateBoundToken(TokenValidationContext context)
    {
        return context switch
        {
            { AuthorizedGrant.Context.CertificateSha256Thumbprint: not null } => true,
            { ClientRequest.ClientCertificate: null } => false,
            _ => AuthenticatesByMutualTls(context.ClientInfo) ||
                 context.ClientInfo.TlsClientCertificateBoundAccessTokens,
        };
    }
}
