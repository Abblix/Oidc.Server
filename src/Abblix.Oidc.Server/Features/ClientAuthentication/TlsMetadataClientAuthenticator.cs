// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Formats.Asn1;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Issuer;
using Abblix.Oidc.Server.Features.Licensing;
using Abblix.Oidc.Server.Model;
using Abblix.Utils;
using Microsoft.Extensions.Logging;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Common;

namespace Abblix.Oidc.Server.Features.ClientAuthentication;

/// <summary>
/// RFC 8705 tls_client_auth authenticator. Validates the presented client certificate's chain against the certificate
/// authorities the tenant lists, then matches it against client metadata: subject DN and/or Subject Alternative Name
/// entries.
/// </summary>
/// <param name="logger">Records why a certificate authenticates no client.</param>
/// <param name="clock">The time the certificate chain's validity periods are judged at.</param>
public partial class TlsMetadataClientAuthenticator(
    ILogger<TlsMetadataClientAuthenticator> logger,
    TimeProvider clock) : IClientAuthenticator
{
    private readonly MutualTlsCredential _credential = new(ClientAuthenticationMethods.TlsClientAuth);

    /// <summary>
    /// OID for Subject Alternative Name extension (RFC 5280 section 4.2.1.6).
    /// </summary>
    private const string SubjectAlternativeNameOid = "2.5.29.17";

    /// <summary>
    /// Gets the collection of client authentication methods supported by this authenticator.
    /// </summary>
    /// <value>
    /// A collection containing <see cref="ClientAuthenticationMethods.TlsClientAuth"/>.
    /// </value>
    public IEnumerable<string> ClientAuthenticationMethodsSupported
    {
        get { yield return ClientAuthenticationMethods.TlsClientAuth; }
    }

    /// <summary>
    /// Attempts to authenticate a client using mutual TLS with metadata-based certificate validation.
    /// Validates the client certificate against configured Subject DN and/or Subject Alternative Name entries.
    /// </summary>
    /// <param name="tenant">The tenant the request is served at; the client is looked up there alone.</param>
    /// <param name="request">The client request containing the certificate and client ID to authenticate.</param>
    /// <param name="clients">The clients of the request being served, where the client is looked up.</param>
    /// <returns>
    /// A task that returns the authenticated <see cref="ClientInfo"/>, or why it is not one: no certificate presented
    /// as a credential (none at all, no client_id, or a client_id naming no client registered for this method), or one
    /// that does not match the client's metadata.
    /// </returns>
    /// <remarks>
    /// This method implements RFC 8705 tls_client_auth by:
    /// 1. Verifying a client certificate is present
    /// 2. Looking up client configuration by client_id
    /// 3. Checking the client uses tls_client_auth method
    /// 4. Validating the certificate chain against the tenant's certificate authorities
    /// 5. Validating certificate Subject DN (if configured)
    /// 6. Validating certificate SAN entries (if configured)
    /// </remarks>
    public async Task<Result<ClientInfo, OidcError>> TryAuthenticateClientAsync(
        TenantDefinition tenant,
        ClientRequest request,
        IClientInfoProvider clients)
    {
        if (await _credential.FindAsync(tenant, request, clients) is not (var client, var certificate))
            return ClientAuthenticationFailures.NoCredential;

        var options = client.TlsClientAuth;
        if (options == null)
        {
            LogNoTlsMetadataConfigured(client.ClientId);
            return ClientAuthenticationFailures.InvalidCredential;
        }

        // A tenant listing no certificate authority has no anchor for the chain to end at, so it is refused here too
        if (TlsClientAuthCertificateAuthorities.WhyNotChained(tenant, certificate, clock.GetUtcNow()) is { } whyNot)
        {
            LogChainNotValidated(client.ClientId, whyNot);
            return ClientAuthenticationFailures.InvalidCredential;
        }

        if (!MatchSubjectDn(options.SubjectDn, certificate))
            return ClientAuthenticationFailures.InvalidCredential;

        if (!MatchSans(options, certificate))
            return ClientAuthenticationFailures.InvalidCredential;

        LogAuthenticated(client.ClientId);
        return client;
    }

    /// <inheritdoc />
    public Task<IEnumerable<string>> FindPresentedCredentialsAsync(
        TenantDefinition tenant,
        ClientRequest request,
        IClientInfoProvider clients)
        => _credential.FindPresentedAsync(tenant, request, clients);

    /// <summary>
    /// Validates the certificate's Subject Distinguished Name against the required DN, parsed from its RFC 4514
    /// string and compared by the distinguishedNameMatch rule (<see cref="DistinguishedNameMatch"/>).
    /// </summary>
    /// <param name="requiredDn">The required Subject DN in RFC 4514 format, or null if not required.</param>
    /// <param name="cert">The client certificate to validate.</param>
    /// <returns>
    /// True if the DN matches or no DN is required; false if it does not match or does not parse.
    /// </returns>
    private static bool MatchSubjectDn(string? requiredDn, X509Certificate2 cert)
    {
        if (string.IsNullOrWhiteSpace(requiredDn))
            return true;

        // The required DN is validated at registration time (TlsClientAuthValidator), so a parse
        // failure here can only mean a misconfigured client; authentication fails closed.
        X500DistinguishedName requiredX500Dn;
        try
        {
            requiredX500Dn = new X500DistinguishedName(requiredDn);
        }
        catch (CryptographicException)
        {
            return false;
        }

        return DistinguishedNameMatch.Matches(cert.SubjectName, requiredX500Dn);
    }

    /// <summary>
    /// Validates the certificate's Subject Alternative Name (SAN) entries against required values.
    /// Checks DNS names, URIs, IP addresses, and email addresses based on client configuration.
    /// </summary>
    /// <param name="options">The TLS client authentication options containing required SAN entries.</param>
    /// <param name="cert">The client certificate to validate.</param>
    /// <returns>
    /// True if all required SAN entries are present in the certificate or no SAN checks are configured;
    /// false if any required entry is missing or the certificate has no SAN extension.
    /// </returns>
    /// <remarks>
    /// SAN matching is case-insensitive for DNS names.
    /// All configured SAN entries must be present in the certificate for validation to succeed.
    /// </remarks>
    private static bool MatchSans(TlsClientAuthOptions options, X509Certificate2 cert)
    {
        var requirements = SanRequirements(options).ToArray();
        if (requirements.Length == 0)
            return true;

        var san = GetSubjectAlternativeName(cert);
        return san != null && requirements.All(isMetBy => isMetBy(san));
    }

    /// <summary>
    /// One requirement per SAN kind the client configured: every value it lists must be among the certificate's
    /// entries of that kind.
    /// </summary>
    /// <remarks>
    /// Specification: each kind is a predicate over the parsed entries, so a kind left unconfigured adds nothing
    /// to check rather than a condition that has to be skipped.
    /// </remarks>
    /// <param name="options">The client's TLS client authentication options.</param>
    private static IEnumerable<Func<SanEntries, bool>> SanRequirements(TlsClientAuthOptions options)
    {
        if (options.SanDns is { Length: > 0 } dnsNames)
            yield return san => dnsNames.All(d => san.DnsNames.Contains(d));

        // Compared as written, the simple string comparison of RFC 3986 section 6.2.1
        if (options.SanUris is { Length: > 0 } uris)
            yield return san => uris.All(u => san.Uris.Contains(u.OriginalString));

        // RFC 8705 section 2.1.2: "the IP address comparison of the value in this parameter and the SAN entry in the
        // certificate is to be done in binary format", so each spelling of one address matches it
        if (options.SanIps is { Length: > 0 } ips)
            yield return san => ips.All(ip => IPAddress.TryParse(ip, out var address) && san.Ips.Contains(address));

        if (options.SanEmails is { Length: > 0 } emails)
            yield return san => emails.All(e => san.Emails.Any(presented => IsSameMailbox(e, presented)));
    }

    private static bool IsSameMailbox(string registered, string presented)
    {
        var hostStart = registered.LastIndexOf('@') + 1;

        return presented.StartsWith(registered[..hostStart], StringComparison.Ordinal)
            && presented.Skip(hostStart).Select(LowerAscii).SequenceEqual(registered.Skip(hostStart).Select(LowerAscii));
    }

    private static char LowerAscii(char c) => char.IsAsciiLetterUpper(c) ? char.ToLowerInvariant(c) : c;

    /// <summary>
    /// Represents parsed Subject Alternative Name entries from a certificate.
    /// Provides collections of DNS names, URIs, IP addresses, and email addresses.
    /// </summary>
    private sealed class SanEntries
    {
        /// <summary>
        /// Gets the collection of DNS names from the SAN extension.
        /// Comparison is case-insensitive per DNS standards.
        /// </summary>
        public HashSet<string> DnsNames { get; } = new(StringComparer.OrdinalIgnoreCase);

        /// <summary>
        /// Gets the collection of URIs from the SAN extension, as the certificate writes them.
        /// </summary>
        public HashSet<string> Uris { get; } = new(StringComparer.Ordinal);

        /// <summary>
        /// Gets the collection of IP addresses from the SAN extension.
        /// </summary>
        public HashSet<IPAddress> Ips { get; } = new();

        /// <summary>
        /// Gets the collection of email addresses from the SAN extension.
        /// </summary>
        public HashSet<string> Emails { get; } = new(StringComparer.Ordinal);
    }

    /// <summary>
    /// Extracts and parses Subject Alternative Name entries from a certificate.
    /// Locates the SAN extension and delegates to the extension parser.
    /// </summary>
    /// <param name="certificate">The certificate to extract SAN entries from.</param>
    /// <returns>
    /// A <see cref="SanEntries"/> object containing all parsed SAN entries,
    /// or null if the certificate has no SAN extension or parsing fails.
    /// </returns>
    private static SanEntries? GetSubjectAlternativeName(X509Certificate2 certificate)
    {
        var extension = certificate.Extensions.FirstOrDefault(
            ext => ext.Oid is { Value: SubjectAlternativeNameOid });

        if (extension == null)
            return null;

        try
        {
            return GetSubjectAlternativeName(extension);
        }
        catch
        {
            return null;
        }
    }

    /// <summary>
    /// Parses Subject Alternative Name entries from a certificate extension using ASN.1 decoding.
    /// Extracts DNS names, URIs, IP addresses, and email addresses per RFC 5280.
    /// </summary>
    /// <param name="extension">The X.509 extension containing the SAN data.</param>
    /// <returns>
    /// A <see cref="SanEntries"/> object containing all parsed entries.
    /// </returns>
    /// <remarks>
    /// Uses <see cref="AsnReader"/> for proper ASN.1 DER decoding, avoiding locale-dependent parsing.
    /// Unsupported GeneralName types (otherName, directoryName, x400Address, etc.) are skipped.
    /// </remarks>
    private static SanEntries GetSubjectAlternativeName(X509Extension extension)
    {
        var entries = new SanEntries();
        var reader = new AsnReader(extension.RawData, AsnEncodingRules.DER);

        // SubjectAltName is a SEQUENCE OF GeneralName
        var sequenceReader = reader.ReadSequence();

        while (sequenceReader.HasData)
        {
            var tag = sequenceReader.PeekTag();
            var name = (GeneralNameTag)tag.TagValue;

            // The certificate is foreign input: a tag beyond the RFC 5280 list is read past rather than refused.
            if (Enum.IsDefined(name))
                ReadName(sequenceReader, tag, name, entries);
            else
                sequenceReader.ReadEncodedValue();
        }

        return entries;
    }

    private static void ReadName(AsnReader sequenceReader, Asn1Tag tag, GeneralNameTag name, SanEntries entries)
    {
            switch (name)
            {
                case GeneralNameTag.Rfc822Name:
                    var email = Encoding.UTF8.GetString(sequenceReader.ReadOctetString(tag));
                    entries.Emails.Add(email);
                    break;

                case GeneralNameTag.DnsName:
                    var dns = Encoding.UTF8.GetString(sequenceReader.ReadOctetString(tag));
                    entries.DnsNames.Add(dns);
                    break;

                case GeneralNameTag.UniformResourceIdentifier:
                    entries.Uris.Add(Encoding.UTF8.GetString(sequenceReader.ReadOctetString(tag)));
                    break;

                case GeneralNameTag.IpAddress:
                    entries.Ips.Add(new IPAddress(sequenceReader.ReadOctetString(tag)));
                    break;

                // The name forms client authentication does not match on are read past.
                case GeneralNameTag.OtherName:
                case GeneralNameTag.X400Address:
                case GeneralNameTag.DirectoryName:
                case GeneralNameTag.EdiPartyName:
                case GeneralNameTag.RegisteredId:
                    sequenceReader.ReadEncodedValue();
                    break;

                default:
                    throw new ArgumentOutOfRangeException(nameof(name), name, "A general name form without a reading rule.");
            }
    }
}
