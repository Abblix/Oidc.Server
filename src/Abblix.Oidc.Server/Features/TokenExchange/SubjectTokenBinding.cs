// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Utils;

namespace Abblix.Oidc.Server.Features.TokenExchange;

/// <summary>
/// The key a subject_token or an actor_token is bound to, carried into the exchange so the token endpoint requires its
/// proof from the client the token was issued to, whichever kind of token it is.
/// </summary>
/// <remarks>
/// This is the server's policy rather than a clause of RFC 8693: a sender-constrained token (RFC 9700 sections 2.2.1 and
/// 2.2.2) must not buy new tokens, or name their actor, for whoever holds it without its key. The client the token was
/// issued to is the one that holds the key, so it is held to the binding; another client exchanging the token through
/// <see cref="ClientInfo.AllowCrossClientSubjectTokenExchange"/>, a broker or resource server acting for the holder, never
/// had that key and is not.
/// </remarks>
internal static class SubjectTokenBinding
{
    /// <summary>
    /// The DPoP key thumbprint and the certificate thumbprint <paramref name="requester"/> must prove to exchange
    /// <paramref name="subject"/> with <paramref name="actor"/> acting for it: those of the tokens issued to the
    /// requester itself. One request proves one key and presents one certificate, so when both tokens are the
    /// requester's and are bound to different ones, the exchange is refused.
    /// </summary>
    /// <param name="subject">What the resolver read from the subject_token.</param>
    /// <param name="actor">What the resolver read from the actor_token, null when the request had none.</param>
    /// <param name="requester">The client requesting the exchange.</param>
    public static Result<(string? ProofKeyThumbprint, string? CertificateSha256Thumbprint), OidcError> RequiredOf(
        SubjectTokenContext subject,
        SubjectTokenContext? actor,
        ClientInfo requester)
    {
        var ofSubject = RequiredOf(subject, requester);
        var ofActor = RequiredOf(actor, requester);

        if (AreDifferent(ofSubject.ProofKeyThumbprint, ofActor.ProofKeyThumbprint))
        {
            return new OidcError(
                ErrorCodes.InvalidRequest,
                "The subject token and the actor token are bound to different DPoP keys. Obtain both tokens under one key.");
        }

        if (AreDifferent(ofSubject.CertificateSha256Thumbprint, ofActor.CertificateSha256Thumbprint))
        {
            return new OidcError(
                ErrorCodes.InvalidRequest,
                "The subject token and the actor token are bound to different client certificates. " +
                "Obtain both tokens under one certificate.");
        }

        return (
            ofSubject.ProofKeyThumbprint ?? ofActor.ProofKeyThumbprint,
            ofSubject.CertificateSha256Thumbprint ?? ofActor.CertificateSha256Thumbprint);
    }

    private static (string? ProofKeyThumbprint, string? CertificateSha256Thumbprint) RequiredOf(
        SubjectTokenContext? token,
        ClientInfo requester)
        => token is not null && string.Equals(token.OriginalClientId, requester.ClientId, StringComparison.Ordinal)
            ? (token.ProofKeyThumbprint, token.CertificateSha256Thumbprint)
            : (null, null);

    private static bool AreDifferent(string? ofSubject, string? ofActor)
        => ofSubject is not null && ofActor is not null &&
           !string.Equals(ofSubject, ofActor, StringComparison.Ordinal);

    /// <summary>
    /// <paramref name="context"/> bound as <paramref name="token"/> is: to the DPoP key and the client certificate
    /// its confirmation names, if any.
    /// </summary>
    /// <param name="context">What the resolver read from the token.</param>
    /// <param name="token">The payload of the token.</param>
    public static SubjectTokenContext BoundAs(this SubjectTokenContext context, JsonWebTokenPayload token)
        => token.Confirmation is { } confirmation
            ? context with
            {
                ProofKeyThumbprint = confirmation.JwkThumbprint ?? context.ProofKeyThumbprint,
                CertificateSha256Thumbprint =
                    confirmation.CertificateSha256Thumbprint ?? context.CertificateSha256Thumbprint,
            }
            : context;
}
