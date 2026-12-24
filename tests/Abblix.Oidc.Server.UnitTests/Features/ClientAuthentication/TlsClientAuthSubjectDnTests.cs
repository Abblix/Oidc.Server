// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Formats.Asn1;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ClientAuthentication;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Model;
using Abblix.Tests.Shared;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.ClientAuthentication;

// RFC 8705 section 2.1 compares subject DNs predictably, as RFC 4517 distinguishedNameMatch does, after the
// RFC 4518 string preparation RFC 5280 section 7.1 applies
public class TlsClientAuthSubjectDnTests
{
    private const string ClientId = "dn-client";

    private static readonly TestCertificateAuthority Authority = TestCertificateAuthority.Create("CN=DN Test Root CA");

    private static async Task<bool> AuthenticatesAsync(string registeredDn, X500DistinguishedName subject)
    {
        var client = new ClientInfo(ClientId)
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.TlsClientAuth,
            TlsClientAuth = new TlsClientAuthOptions { SubjectDn = registeredDn },
        };
        var clients = new Mock<IClientInfoProvider>();
        clients.Setup(x => x.TryFindClientAsync(ClientId)).ReturnsAsync(client);

        using var certificate = Authority.Issue(subject);
        var result = await new TlsMetadataClientAuthenticator(
                NullLogger<TlsMetadataClientAuthenticator>.Instance,
                clients.Object,
                Options.Create(new OidcOptions { TlsClientAuthCertificateAuthorities = [Authority.RootEncoded] }))
            .TryAuthenticateClientAsync(new ClientRequest { ClientId = ClientId, ClientCertificate = certificate });
        return result is not null;
    }

    // UTF8String values, as OpenSSL writes by default; the builder encodes the name it is given most specific first
    private static X500DistinguishedName Utf8Subject()
    {
        var builder = new X500DistinguishedNameBuilder();
        builder.AddCommonName("client");
        builder.AddOrganizationName("Example Org");
        builder.AddCountryOrRegion("US");
        return builder.Build();
    }

    // The registered string parses to PrintableString values, which name the same as the certificate's UTF8String ones
    [Fact]
    public async Task Utf8SubjectMatchesTheRegisteredString()
    {
        Assert.True(await AuthenticatesAsync("CN=client, O=Example Org, C=US", Utf8Subject()));
    }

    [Fact]
    public async Task CaseAndInsignificantSpacesDoNotMatter()
    {
        Assert.True(await AuthenticatesAsync("CN=CLIENT, O=example   org, C=us", Utf8Subject()));
    }

    // RFC 4518 section 2.3: a string is normalized to form KC, which makes a fullwidth E an ordinary one
    [Fact]
    public async Task CompatibilityFormsDoNotMatter()
    {
        Assert.True(await AuthenticatesAsync("CN=client, O=\uFF25xample Org, C=US", Utf8Subject()));
    }

    [Theory]
    [InlineData("CN=other, O=Example Org, C=US")]
    [InlineData("C=US, O=Example Org, CN=client")]
    [InlineData("CN=client, O=Example Org")]
    [InlineData("O=Example Org, C=US")]
    [InlineData("CN=client, O=Example Org, C=US, L=Somewhere")]
    [InlineData("CN=client, OU=Example Org, C=US")]
    public async Task AnotherNameDoesNotMatch(string registeredDn)
    {
        Assert.False(await AuthenticatesAsync(registeredDn, Utf8Subject()));
    }

    // RFC 4517 section 4.2.15: RDNs match only with the same number of attribute value assertions
    [Fact]
    public async Task MultiValuedRdnDoesNotMatchOneOfItsValues()
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            WriteRdn(writer, (CountryOid, "US"));
            WriteRdn(writer, (OrganizationOid, "Example Org"));
            WriteRdn(writer, (CommonNameOid, "client"), (UserIdOid, "42"));
        }

        Assert.False(await AuthenticatesAsync(
            "CN=client, O=Example Org, C=US", new X500DistinguishedName(writer.Encode())));
    }

    [Fact]
    public void AValueThatIsNoStringIsComparedByItsEncoding()
    {
        Assert.True(DistinguishedNameMatch.Matches(WithSerial([1, 2]), WithSerial([1, 2])));
        Assert.False(DistinguishedNameMatch.Matches(WithSerial([1, 2]), WithSerial([1, 3])));
    }

    [Fact]
    public void ANameThatDoesNotDecodeMatchesNothing()
    {
        // A sequence announcing more bytes than follow
        var truncated = new X500DistinguishedName([0x30, 0x05, 0x31]);

        Assert.False(DistinguishedNameMatch.Matches(truncated, truncated));
    }

    private static X500DistinguishedName WithSerial(byte[] serial)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        using (writer.PushSetOf())
        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier("2.5.4.5");
            writer.WriteOctetString(serial);
        }

        return new X500DistinguishedName(writer.Encode());
    }

    private const string CountryOid = "2.5.4.6";
    private const string OrganizationOid = "2.5.4.10";
    private const string CommonNameOid = "2.5.4.3";
    private const string UserIdOid = "0.9.2342.19200300.100.1.1";

    private static void WriteRdn(AsnWriter writer, params (string Oid, string Value)[] attributes)
    {
        using (writer.PushSetOf())
        {
            foreach (var (oid, value) in attributes)
            {
                using (writer.PushSequence())
                {
                    writer.WriteObjectIdentifier(oid);
                    writer.WriteCharacterString(UniversalTagNumber.UTF8String, value);
                }
            }
        }
    }
}
