// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Formats.Asn1;
using System.Net;
using System.Threading.Tasks;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ClientAuthentication;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Model;
using Microsoft.Extensions.Logging;
using Moq;
using Xunit;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Utils;
using Abblix.Oidc.Server.Common;
using Abblix.Tests.Shared;

namespace Abblix.Oidc.Server.UnitTests.Features.ClientAuthentication;

public class TlsMetadataClientAuthenticatorTests
{
    private readonly Mock<ILogger<TlsMetadataClientAuthenticator>> _loggerMock;
    private readonly Mock<IClientInfoProvider> _clientInfoProviderMock;
    private readonly TlsMetadataClientAuthenticator _authenticator;

    public TlsMetadataClientAuthenticatorTests()
    {
        _loggerMock = new Mock<ILogger<TlsMetadataClientAuthenticator>>();
        _clientInfoProviderMock = new Mock<IClientInfoProvider>();

        _authenticator = new TlsMetadataClientAuthenticator(
            _loggerMock.Object,
            TimeProvider.System);
    }

    private static readonly TestCertificateAuthority Authority = TestCertificateAuthority.Create();

    private static TenantDefinition Tenant => TrustingAuthorities(Authority.RootEncoded);

    private static TenantDefinition TrustingAuthorities(params string[] authorities) => new()
    {
        Id = SingleIssuer.Tenant.Id,
        Issuer = SingleIssuer.Tenant.Issuer,
        TlsClientAuthCertificateAuthorities = authorities,
    };

    [Fact]
    public void ClientAuthenticationMethodsSupported_ShouldContainTlsClientAuth()
    {
        var methods = _authenticator.ClientAuthenticationMethodsSupported;

        Assert.Contains(ClientAuthenticationMethods.TlsClientAuth, methods);
    }

    [Fact]
    public async Task TryAuthenticateClientAsync_WithNoCertificate_ShouldReturnNull()
    {
        var request = new ClientRequest
        {
            ClientId = "test-client",
            ClientCertificate = null,
        };

        var result = await _authenticator.TryAuthenticateClientAsync(Tenant, request, _clientInfoProviderMock.Object);

        Assert.False(result.TryGetSuccess(out _));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public async Task TryAuthenticateClientAsync_WithNoClientId_ShouldReturnNull(string? clientId)
    {
        var request = new ClientRequest
        {
            ClientId = clientId!,
            ClientCertificate = CreateCertificate("CN=Test Client"),
        };

        var result = await _authenticator.TryAuthenticateClientAsync(Tenant, request, _clientInfoProviderMock.Object);

        Assert.IsType<UnauthenticatedCallerError>(result.GetFailure());
    }

    [Fact]
    public async Task TryAuthenticateClientAsync_WithUnknownClient_ShouldReturnNull()
    {
        var request = new ClientRequest
        {
            ClientId = "unknown-client",
            ClientCertificate = CreateCertificate("CN=Test Client"),
        };

        _clientInfoProviderMock
            .Setup(x => x.FindClientAsync(TestTenant.Matched, "unknown-client"))
            .ReturnsAsync(ClientAbsence.Unknown);

        var result = await _authenticator.TryAuthenticateClientAsync(Tenant, request, _clientInfoProviderMock.Object);

        Assert.IsType<UnauthenticatedCallerError>(result.GetFailure());
    }

    [Theory]
    [InlineData(ClientAuthenticationMethods.ClientSecretBasic)]
    [InlineData(ClientAuthenticationMethods.ClientSecretPost)]
    [InlineData(ClientAuthenticationMethods.SelfSignedTlsClientAuth)]
    public async Task TryAuthenticateClientAsync_WithDifferentAuthMethod_ShouldReturnNull(string authMethod)
    {
        var request = new ClientRequest
        {
            ClientId = "test-client",
            ClientCertificate = CreateCertificate("CN=Test Client"),
        };

        var client = new ClientInfo("test-client")
        {
            TokenEndpointAuthMethod = authMethod,
        };

        _clientInfoProviderMock
            .Setup(x => x.FindClientAsync(TestTenant.Matched, "test-client"))
            .ReturnsAsync(client);

        var result = await _authenticator.TryAuthenticateClientAsync(Tenant, request, _clientInfoProviderMock.Object);

        Assert.IsType<UnauthenticatedCallerError>(result.GetFailure());
    }

    [Fact]
    public async Task TryAuthenticateClientAsync_WithNoTlsMetadata_ShouldReturnNull()
    {
        var request = new ClientRequest
        {
            ClientId = "test-client",
            ClientCertificate = CreateCertificate("CN=Test Client"),
        };

        var client = new ClientInfo("test-client")
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.TlsClientAuth,
            TlsClientAuth = null,
        };

        _clientInfoProviderMock
            .Setup(x => x.FindClientAsync(TestTenant.Matched, "test-client"))
            .ReturnsAsync(client);

        var result = await _authenticator.TryAuthenticateClientAsync(Tenant, request, _clientInfoProviderMock.Object);

        Assert.False(result.TryGetSuccess(out _));
    }

    [Fact]
    public async Task TryAuthenticateClientAsync_WithMatchingSubjectDn_ShouldReturnClient()
    {
        const string subjectDn = "CN=client.example.com,O=Example Corp,C=US";
        var cert = CreateCertificate(subjectDn);

        var request = new ClientRequest
        {
            ClientId = "test-client",
            ClientCertificate = cert,
        };

        var client = new ClientInfo("test-client")
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.TlsClientAuth,
            TlsClientAuth = new TlsClientAuthOptions
            {
                SubjectDn = subjectDn,
            },
        };

        _clientInfoProviderMock
            .Setup(x => x.FindClientAsync(TestTenant.Matched, "test-client"))
            .ReturnsAsync(client);

        var result = await _authenticator.TryAuthenticateClientAsync(Tenant, request, _clientInfoProviderMock.Object);

        Assert.True(result.TryGetSuccess(out _));
        Assert.Equal(client, result);
    }

    [Fact]
    public async Task TryAuthenticateClientAsync_WithNonMatchingSubjectDn_ShouldReturnNull()
    {
        var cert = CreateCertificate("CN=client.example.com,O=Example Corp");

        var request = new ClientRequest
        {
            ClientId = "test-client",
            ClientCertificate = cert,
        };

        var client = new ClientInfo("test-client")
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.TlsClientAuth,
            TlsClientAuth = new TlsClientAuthOptions
            {
                SubjectDn = "CN=different.example.com,O=Example Corp",
            },
        };

        _clientInfoProviderMock
            .Setup(x => x.FindClientAsync(TestTenant.Matched, "test-client"))
            .ReturnsAsync(client);

        var result = await _authenticator.TryAuthenticateClientAsync(Tenant, request, _clientInfoProviderMock.Object);

        Assert.False(result.TryGetSuccess(out _));
    }

    [Fact]
    public async Task TryAuthenticateClientAsync_WithMatchingSanDns_ShouldReturnClient()
    {
        var cert = CreateCertificateWithSan(
            "CN=Test Client",
            dnsNames: ["client.example.com"]);

        var request = new ClientRequest
        {
            ClientId = "test-client",
            ClientCertificate = cert,
        };

        var client = new ClientInfo("test-client")
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.TlsClientAuth,
            TlsClientAuth = new TlsClientAuthOptions
            {
                SanDns = ["client.example.com"],
            },
        };

        _clientInfoProviderMock
            .Setup(x => x.FindClientAsync(TestTenant.Matched, "test-client"))
            .ReturnsAsync(client);

        var result = await _authenticator.TryAuthenticateClientAsync(Tenant, request, _clientInfoProviderMock.Object);

        Assert.True(result.TryGetSuccess(out _));
        Assert.Equal(client, result);
    }

    [Fact]
    public async Task TryAuthenticateClientAsync_WithNonMatchingSanDns_ShouldReturnNull()
    {
        var cert = CreateCertificateWithSan(
            "CN=Test Client",
            dnsNames: ["client.example.com"]);

        var request = new ClientRequest
        {
            ClientId = "test-client",
            ClientCertificate = cert,
        };

        var client = new ClientInfo("test-client")
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.TlsClientAuth,
            TlsClientAuth = new TlsClientAuthOptions
            {
                SanDns = ["different.example.com"],
            },
        };

        _clientInfoProviderMock
            .Setup(x => x.FindClientAsync(TestTenant.Matched, "test-client"))
            .ReturnsAsync(client);

        var result = await _authenticator.TryAuthenticateClientAsync(Tenant, request, _clientInfoProviderMock.Object);

        Assert.False(result.TryGetSuccess(out _));
    }

    [Fact]
    public async Task TryAuthenticateClientAsync_WithDnsNameDifferentCase_ShouldReturnClient()
    {
        var cert = CreateCertificateWithSan(
            "CN=Test Client",
            dnsNames: ["CLIENT.EXAMPLE.COM"]);

        var request = new ClientRequest
        {
            ClientId = "test-client",
            ClientCertificate = cert,
        };

        var client = new ClientInfo("test-client")
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.TlsClientAuth,
            TlsClientAuth = new TlsClientAuthOptions
            {
                SanDns = ["client.example.com"],
            },
        };

        _clientInfoProviderMock
            .Setup(x => x.FindClientAsync(TestTenant.Matched, "test-client"))
            .ReturnsAsync(client);

        var result = await _authenticator.TryAuthenticateClientAsync(Tenant, request, _clientInfoProviderMock.Object);

        Assert.True(result.TryGetSuccess(out _));
    }

    [Fact]
    public async Task TryAuthenticateClientAsync_WithMatchingSanUri_ShouldReturnClient()
    {
        var cert = CreateCertificateWithSan(
            "CN=Test Client",
            uris: [new Uri("https://example.com/client")]);

        var request = new ClientRequest
        {
            ClientId = "test-client",
            ClientCertificate = cert,
        };

        var client = new ClientInfo("test-client")
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.TlsClientAuth,
            TlsClientAuth = new TlsClientAuthOptions
            {
                SanUris = [new Uri("https://example.com/client")],
            },
        };

        _clientInfoProviderMock
            .Setup(x => x.FindClientAsync(TestTenant.Matched, "test-client"))
            .ReturnsAsync(client);

        var result = await _authenticator.TryAuthenticateClientAsync(Tenant, request, _clientInfoProviderMock.Object);

        Assert.True(result.TryGetSuccess(out _));
        Assert.Equal(client, result);
    }

    [Fact]
    public async Task TryAuthenticateClientAsync_WithMatchingSanIp_ShouldReturnClient()
    {
        var cert = CreateCertificateWithSan(
            "CN=Test Client",
            ipAddresses: [IPAddress.Parse("192.168.1.1")]);

        var request = new ClientRequest
        {
            ClientId = "test-client",
            ClientCertificate = cert,
        };

        var client = new ClientInfo("test-client")
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.TlsClientAuth,
            TlsClientAuth = new TlsClientAuthOptions
            {
                SanIps = ["192.168.1.1"],
            },
        };

        _clientInfoProviderMock
            .Setup(x => x.FindClientAsync(TestTenant.Matched, "test-client"))
            .ReturnsAsync(client);

        var result = await _authenticator.TryAuthenticateClientAsync(Tenant, request, _clientInfoProviderMock.Object);

        Assert.True(result.TryGetSuccess(out _));
        Assert.Equal(client, result);
    }

    [Fact]
    public async Task TryAuthenticateClientAsync_WithMatchingIpv6_ShouldReturnClient()
    {
        var cert = CreateCertificateWithSan(
            "CN=Test Client",
            ipAddresses: [IPAddress.Parse("2001:db8::1")]);

        var request = new ClientRequest
        {
            ClientId = "test-client",
            ClientCertificate = cert,
        };

        var client = new ClientInfo("test-client")
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.TlsClientAuth,
            TlsClientAuth = new TlsClientAuthOptions
            {
                SanIps = ["2001:db8::1"],
            },
        };

        _clientInfoProviderMock
            .Setup(x => x.FindClientAsync(TestTenant.Matched, "test-client"))
            .ReturnsAsync(client);

        var result = await _authenticator.TryAuthenticateClientAsync(Tenant, request, _clientInfoProviderMock.Object);

        Assert.True(result.TryGetSuccess(out _));
    }

    [Fact]
    public async Task TryAuthenticateClientAsync_WithMatchingSanEmail_ShouldReturnClient()
    {
        var cert = CreateCertificateWithSan(
            "CN=Test Client",
            emails: ["client@example.com"]);

        var request = new ClientRequest
        {
            ClientId = "test-client",
            ClientCertificate = cert,
        };

        var client = new ClientInfo("test-client")
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.TlsClientAuth,
            TlsClientAuth = new TlsClientAuthOptions
            {
                SanEmails = ["client@example.com"],
            },
        };

        _clientInfoProviderMock
            .Setup(x => x.FindClientAsync(TestTenant.Matched, "test-client"))
            .ReturnsAsync(client);

        var result = await _authenticator.TryAuthenticateClientAsync(Tenant, request, _clientInfoProviderMock.Object);

        Assert.True(result.TryGetSuccess(out _));
        Assert.Equal(client, result);
    }

    // RFC 5280 section 7.5
    [Theory]
    [InlineData("client@example.com", "client@EXAMPLE.COM", true)]
    [InlineData("client@EXAMPLE.COM", "client@example.com", true)]
    [InlineData("client@example.com", "CLIENT@example.com", false)]
    [InlineData("client@example.com", "client@example.com.example", false)]
    [InlineData("client@example.com", "client@example.co", false)]
    [InlineData("\"a@b\"@example.com", "\"a@b\"@EXAMPLE.COM", true)]
    [InlineData("\"a@b\"@example.com", "\"a@B\"@example.com", false)]
    public async Task TryAuthenticateClientAsync_SanEmail_MatchesLocalPartExactlyAndHostIgnoringCase(
        string registered, string presented, bool matches)
    {
        var cert = CreateCertificateWithSan("CN=Test Client", emails: [presented]);

        Assert.Equal(matches, await AuthenticatesBySanEmailAsync(registered, cert));
    }

    [Fact]
    public async Task TryAuthenticateClientAsync_SanEmail_PicksTheExactEntryAmongThoseDifferingInCase()
    {
        var cert = CreateCertificateWithSan("CN=Test Client", emails: ["CLIENT@example.com", "client@example.com"]);

        Assert.True(await AuthenticatesBySanEmailAsync("client@example.com", cert));
    }

    [Theory]
    [InlineData("client@b\u00FCcher.example", true)]
    [InlineData("client@b\u00FCcher.EXAMPLE", true)]
    [InlineData("client@B\u00DCCHER.example", false)]
    public async Task TryAuthenticateClientAsync_SanEmail_FoldsCaseOfAsciiLettersOnly(string presented, bool matches)
    {
        // The SAN builder writes a host in ASCII form, so these bytes are encoded by hand
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteOctetString(Encoding.UTF8.GetBytes(presented), new Asn1Tag(TagClass.ContextSpecific, 1));
        }

        var extension = new X509Extension("2.5.29.17", writer.Encode(), critical: false);
        var cert = Authority.Issue("CN=Test Client", request => request.CertificateExtensions.Add(extension));

        Assert.Equal(matches, await AuthenticatesBySanEmailAsync("client@b\u00FCcher.example", cert));
    }

    private async Task<bool> AuthenticatesBySanEmailAsync(string registered, X509Certificate2 cert)
    {
        var client = new ClientInfo("test-client")
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.TlsClientAuth,
            TlsClientAuth = new TlsClientAuthOptions { SanEmails = [registered] },
        };

        _clientInfoProviderMock
            .Setup(x => x.FindClientAsync(TestTenant.Matched, "test-client"))
            .ReturnsAsync(client);

        var request = new ClientRequest { ClientId = "test-client", ClientCertificate = cert };
        var result = await _authenticator.TryAuthenticateClientAsync(Tenant, request, _clientInfoProviderMock.Object);

        return result.TryGetSuccess(out _);
    }

    [Fact]
    public async Task TryAuthenticateClientAsync_WithAllMetadataMatching_ShouldReturnClient()
    {
        const string subjectDn = "CN=client.example.com,O=Example Corp";
        var cert = CreateCertificateWithSan(
            subjectDn,
            dnsNames: ["client.example.com", "www.example.com"],
            uris: [new Uri("https://example.com/client")],
            ipAddresses: [IPAddress.Parse("192.168.1.1")],
            emails: ["client@example.com"]);

        var request = new ClientRequest
        {
            ClientId = "test-client",
            ClientCertificate = cert,
        };

        var client = new ClientInfo("test-client")
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.TlsClientAuth,
            TlsClientAuth = new TlsClientAuthOptions
            {
                SubjectDn = subjectDn,
                SanDns = ["client.example.com", "www.example.com"],
                SanUris = [new Uri("https://example.com/client")],
                SanIps = ["192.168.1.1"],
                SanEmails = ["client@example.com"],
            },
        };

        _clientInfoProviderMock
            .Setup(x => x.FindClientAsync(TestTenant.Matched, "test-client"))
            .ReturnsAsync(client);

        var result = await _authenticator.TryAuthenticateClientAsync(Tenant, request, _clientInfoProviderMock.Object);

        Assert.True(result.TryGetSuccess(out _));
        Assert.Equal(client, result);
    }

    [Fact]
    public async Task TryAuthenticateClientAsync_WithNoSanButSanRequired_ShouldReturnNull()
    {
        var cert = CreateCertificate("CN=Test Client");

        var request = new ClientRequest
        {
            ClientId = "test-client",
            ClientCertificate = cert,
        };

        var client = new ClientInfo("test-client")
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.TlsClientAuth,
            TlsClientAuth = new TlsClientAuthOptions
            {
                SanDns = ["client.example.com"],
            },
        };

        _clientInfoProviderMock
            .Setup(x => x.FindClientAsync(TestTenant.Matched, "test-client"))
            .ReturnsAsync(client);

        var result = await _authenticator.TryAuthenticateClientAsync(Tenant, request, _clientInfoProviderMock.Object);

        Assert.False(result.TryGetSuccess(out _));
    }

    [Fact]
    public async Task TryAuthenticateClientAsync_WithSomeSanEntriesMissing_ShouldReturnNull()
    {
        var cert = CreateCertificateWithSan(
            "CN=Test Client",
            dnsNames: ["client.example.com"]);

        var request = new ClientRequest
        {
            ClientId = "test-client",
            ClientCertificate = cert,
        };

        var client = new ClientInfo("test-client")
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.TlsClientAuth,
            TlsClientAuth = new TlsClientAuthOptions
            {
                SanDns = ["client.example.com", "www.example.com"],
            },
        };

        _clientInfoProviderMock
            .Setup(x => x.FindClientAsync(TestTenant.Matched, "test-client"))
            .ReturnsAsync(client);

        var result = await _authenticator.TryAuthenticateClientAsync(Tenant, request, _clientInfoProviderMock.Object);

        Assert.False(result.TryGetSuccess(out _));
    }

    [Fact]
    public async Task TryAuthenticateClientAsync_WithExtraSanEntries_ShouldReturnClient()
    {
        var cert = CreateCertificateWithSan(
            "CN=Test Client",
            dnsNames: ["client.example.com", "www.example.com", "api.example.com"]);

        var request = new ClientRequest
        {
            ClientId = "test-client",
            ClientCertificate = cert,
        };

        var client = new ClientInfo("test-client")
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.TlsClientAuth,
            TlsClientAuth = new TlsClientAuthOptions
            {
                SanDns = ["client.example.com"],
            },
        };

        _clientInfoProviderMock
            .Setup(x => x.FindClientAsync(TestTenant.Matched, "test-client"))
            .ReturnsAsync(client);

        var result = await _authenticator.TryAuthenticateClientAsync(Tenant, request, _clientInfoProviderMock.Object);

        Assert.True(result.TryGetSuccess(out _));
    }

    private static X509Certificate2 CreateCertificate(string subjectName) => Authority.Issue(subjectName);

    private static X509Certificate2 CreateCertificateWithSan(
        string subjectName,
        string[]? dnsNames = null,
        Uri[]? uris = null,
        IPAddress[]? ipAddresses = null,
        string[]? emails = null)
    {
        var sanBuilder = new SubjectAlternativeNameBuilder();

        if (dnsNames != null)
        {
            foreach (var dns in dnsNames)
                sanBuilder.AddDnsName(dns);
        }

        if (uris != null)
        {
            foreach (var uri in uris)
                sanBuilder.AddUri(uri);
        }

        if (ipAddresses != null)
        {
            foreach (var ip in ipAddresses)
                sanBuilder.AddIpAddress(ip);
        }

        if (emails != null)
        {
            foreach (var email in emails)
                sanBuilder.AddEmailAddress(email);
        }

        var extension = sanBuilder.Build();
        return Authority.Issue(subjectName, request => request.CertificateExtensions.Add(extension));
    }

    [Fact]
    public async Task NoCertificate_PresentsNoCredential()
    {
        var result = await _authenticator.TryAuthenticateClientAsync(
            Tenant, new ClientRequest { ClientId = "client" }, _clientInfoProviderMock.Object);

        Assert.IsType<UnauthenticatedCallerError>(result.GetFailure());
    }

    // RFC 8705 sections 2 and 4: a certificate is a credential only for a mutual-TLS client, and only binds the tokens
    // of any other
    [Theory]
    [InlineData(ClientAuthenticationMethods.ClientSecretBasic)]
    [InlineData(ClientAuthenticationMethods.ClientSecretPost)]
    [InlineData(ClientAuthenticationMethods.ClientSecretJwt)]
    [InlineData(ClientAuthenticationMethods.PrivateKeyJwt)]
    [InlineData(ClientAuthenticationMethods.None)]
    [InlineData(ClientAuthenticationMethods.SelfSignedTlsClientAuth)]
    public async Task CertificateOfAClientRegisteredForAnotherMethod_PresentsNoCredential(string authMethod)
    {
        var request = new ClientRequest { ClientId = "test-client", ClientCertificate = CreateCertificate("CN=test-client") };
        _clientInfoProviderMock
            .Setup(x => x.FindClientAsync(TestTenant.Matched, "test-client"))
            .ReturnsAsync(new ClientInfo("test-client") { TokenEndpointAuthMethod = authMethod });

        Assert.Empty(await _authenticator.FindPresentedCredentialsAsync(Tenant, request, _clientInfoProviderMock.Object));
        var result = await _authenticator.TryAuthenticateClientAsync(Tenant, request, _clientInfoProviderMock.Object);
        Assert.IsType<UnauthenticatedCallerError>(result.GetFailure());
    }

    [Fact]
    public async Task CertificateOfAClientRegisteredForThisMethod_IsPresented()
    {
        var request = new ClientRequest { ClientId = "test-client", ClientCertificate = CreateCertificate("CN=test-client") };
        _clientInfoProviderMock
            .Setup(x => x.FindClientAsync(TestTenant.Matched, "test-client"))
            .ReturnsAsync(new ClientInfo("test-client") { TokenEndpointAuthMethod = ClientAuthenticationMethods.TlsClientAuth });

        Assert.Equal(
            [nameof(ClientRequest.ClientCertificate)],
            await _authenticator.FindPresentedCredentialsAsync(Tenant, request, _clientInfoProviderMock.Object));
    }

    // RFC 8705 section 2 has the client include client_id with mutual-TLS client authentication
    [Fact]
    public async Task CertificateWithoutClientId_IsNotPresented()
    {
        var request = new ClientRequest { ClientCertificate = CreateCertificate("CN=test-client") };

        Assert.Empty(await _authenticator.FindPresentedCredentialsAsync(Tenant, request, _clientInfoProviderMock.Object));
    }

    [Fact]
    public async Task CertificateOfAnUnknownClient_IsNotPresented()
    {
        var request = new ClientRequest { ClientId = "unknown-client", ClientCertificate = CreateCertificate("CN=Test Client") };
        _clientInfoProviderMock
            .Setup(x => x.FindClientAsync(TestTenant.Matched, "unknown-client"))
            .ReturnsAsync(ClientAbsence.Unknown);

        Assert.Empty(await _authenticator.FindPresentedCredentialsAsync(Tenant, request, _clientInfoProviderMock.Object));
    }
}
