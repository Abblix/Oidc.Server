// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Abblix.Oidc.Server.Common.Configuration;

namespace Abblix.Oidc.Server.Features.ClientAuthentication;

/// <summary>
/// The certificate authorities the server trusts for <c>tls_client_auth</c>
/// (<see cref="OidcOptions.TlsClientAuthCertificateAuthorities"/>): whether a presented client certificate chains to
/// them, and why a list of them cannot be served.
/// </summary>
internal static class TlsClientAuthCertificateAuthorities
{
    /// <summary>
    /// The extended key usage a client certificate is issued for when it names any (RFC 5280 section 4.2.1.12,
    /// id-kp-clientAuth: "TLS WWW client authentication").
    /// </summary>
    private const string ClientAuthenticationUsage = "1.3.6.1.5.5.7.3.2";

    private const string Setting = nameof(OidcOptions.TlsClientAuthCertificateAuthorities);

    /// <summary>
    /// Why <paramref name="certificate"/> is not validated against <paramref name="listed"/> at
    /// <paramref name="now"/>, or null when it is.
    /// </summary>
    /// <remarks>
    /// RFC 8705 section 2.1 has the PKI method rely "on a validated certificate chain [RFC5280]", built here against
    /// the listed authorities alone, whatever the TLS layer or a proxy in front of it accepted. Nothing is
    /// downloaded: the addresses a certificate names for its issuers are written by whoever made it. Revocation is
    /// not checked, which section 2.1 leaves "a deployment decision at the discretion of the authorization server".
    /// </remarks>
    /// <param name="listed">The authorities the chain ends at and passes through, each base64-encoded DER.</param>
    /// <param name="certificate">The client certificate presented.</param>
    /// <param name="now">The time the certificates' validity periods are judged at.</param>
    /// <param name="found">Certificates the chain engine finds beside the list, as a certificate store of the host
    /// would supply them.</param>
    public static string? WhyNotChained(
        IReadOnlyCollection<string> listed,
        X509Certificate2 certificate,
        DateTimeOffset now,
        params X509Certificate2[] found)
    {
        var authorities = Array.ConvertAll(listed.ToArray(), Load);
        try
        {
            using var chain = new X509Chain();
            var policy = chain.ChainPolicy;
            policy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            policy.DisableCertificateDownloads = true;
            policy.RevocationMode = X509RevocationMode.NoCheck;
            policy.VerificationTime = now.UtcDateTime;
            policy.VerificationTimeIgnored = false;
            policy.ApplicationPolicy.Add(new Oid(ClientAuthenticationUsage));
            policy.ExtraStore.AddRange(found);

            foreach (var authority in authorities)
                (IsSelfSigned(authority) ? policy.CustomTrustStore : policy.ExtraStore).Add(authority);

            if (!chain.Build(certificate))
                return string.Join(", ", chain.ChainStatus.Select(status => status.Status).Distinct());

            // The chain engine may also take an intermediate from a certificate store of the host
            return chain.ChainElements.Skip(1).All(element => IsListed(element.Certificate, authorities))
                ? null
                : "the chain passes through an authority that is not listed";
        }
        finally
        {
            foreach (var authority in authorities)
                authority.Dispose();
        }
    }

    /// <summary>
    /// Why the listed authorities cannot be served, each reason, or none when they can: each one is a certificate
    /// authority's certificate, and at least one is self-signed, so a chain can end somewhere.
    /// </summary>
    /// <param name="listed">The authorities the host lists, each base64-encoded DER.</param>
    public static IEnumerable<string> Refusals(IReadOnlyCollection<string> listed)
    {
        if (listed.Count == 0)
            yield break;

        var anchors = 0;
        var index = 0;
        foreach (var value in listed)
        {
            if (Refusal(value, ref anchors) is { } refusal)
                yield return $"{Setting}[{index}] {refusal}";

            index++;
        }

        if (anchors == 0)
            yield return $"{Setting} lists no self-signed certificate, so no chain can end at a trust anchor.";
    }

    private static string? Refusal(string value, ref int anchors)
    {
        X509Certificate2 certificate;
        try
        {
            certificate = Load(value);
        }
        catch (Exception ex) when (ex is FormatException or CryptographicException)
        {
            return "is not a base64-encoded DER certificate.";
        }

        using (certificate)
        {
            if (certificate.Extensions.OfType<X509BasicConstraintsExtension>().FirstOrDefault()
                is not { CertificateAuthority: true })
            {
                return "is not the certificate of a certificate authority.";
            }

            if (IsSelfSigned(certificate))
                anchors++;

            return null;
        }
    }

    private static X509Certificate2 Load(string value)
        => X509CertificateLoader.LoadCertificate(Convert.FromBase64String(value));

    private static bool IsListed(X509Certificate2 certificate, X509Certificate2[] authorities)
        => authorities.Any(authority => authority.RawData.AsSpan().SequenceEqual(certificate.RawData));

    /// <summary>
    /// A self-signed certificate names itself as its issuer, which is what makes it the end of a chain.
    /// </summary>
    private static bool IsSelfSigned(X509Certificate2 certificate)
        => certificate.SubjectName.RawData.AsSpan().SequenceEqual(certificate.IssuerName.RawData);
}
