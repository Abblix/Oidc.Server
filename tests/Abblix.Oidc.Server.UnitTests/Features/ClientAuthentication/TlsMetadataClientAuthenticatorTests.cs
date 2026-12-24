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
using System.Text;
using System.Threading.Tasks;
using System.Security.Cryptography.X509Certificates;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ClientAuthentication;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Abblix.Tests.Shared;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.ClientAuthentication;

/// <summary>
/// Unit tests for <see cref="TlsMetadataClientAuthenticator"/> verifying RFC 8705
/// metadata-based TLS client authentication via Subject DN and SAN validation.
/// </summary>
public class TlsMetadataClientAuthenticatorTests
{
    private static readonly TestCertificateAuthority Authority = TestCertificateAuthority.Create();

    private readonly Mock<ILogger<TlsMetadataClientAuthenticator>> _loggerMock;
    private readonly Mock<IClientInfoProvider> _clientInfoProviderMock;
    private readonly TlsMetadataClientAuthenticator _authenticator;

    public TlsMetadataClientAuthenticatorTests()
    {
        _loggerMock = new Mock<ILogger<TlsMetadataClientAuthenticator>>();
        _clientInfoProviderMock = new Mock<IClientInfoProvider>();

        _authenticator = new TlsMetadataClientAuthenticator(
            _loggerMock.Object,
            _clientInfoProviderMock.Object,
            Options.Create(new OidcOptions { TlsClientAuthCertificateAuthorities = [Authority.RootEncoded] }));
    }

    /// <summary>
    /// Verifies authenticator advertises tls_client_auth method.
    /// </summary>
    [Fact]
    public void ClientAuthenticationMethodsSupported_ShouldContainTlsClientAuth()
    {
        // Act
        var methods = _authenticator.ClientAuthenticationMethodsSupported;

        // Assert
        Assert.Contains(ClientAuthenticationMethods.TlsClientAuth, methods);
    }

    /// <summary>
    /// Verifies an authenticator given no certificate authorities advertises no method.
    /// </summary>
    [Fact]
    public void ClientAuthenticationMethodsSupported_WithNoAuthorities_ShouldBeEmpty()
    {
        var authenticator = new TlsMetadataClientAuthenticator(_loggerMock.Object, _clientInfoProviderMock.Object);

        Assert.Empty(authenticator.ClientAuthenticationMethodsSupported);
    }

    /// <summary>
    /// Verifies authentication fails when no client certificate is provided.
    /// </summary>
    [Fact]
    public async Task TryAuthenticateClientAsync_WithNoCertificate_ShouldReturnNull()
    {
        // Arrange
        var request = new ClientRequest
        {
            ClientId = "test-client",
            ClientCertificate = null,
        };

        // Act
        var result = await _authenticator.TryAuthenticateClientAsync(request);

        // Assert
        Assert.Null(result);
    }

    /// <summary>
    /// Verifies authentication fails when client_id is not provided.
    /// </summary>
    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public async Task TryAuthenticateClientAsync_WithNoClientId_ShouldReturnNull(string? clientId)
    {
        // Arrange
        var request = new ClientRequest
        {
            ClientId = clientId!,
            ClientCertificate = CreateCertificate("CN=Test Client"),
        };

        // Act
        var result = await _authenticator.TryAuthenticateClientAsync(request);

        // Assert
        Assert.Null(result);
    }

    /// <summary>
    /// Verifies authentication fails when client is not found.
    /// </summary>
    [Fact]
    public async Task TryAuthenticateClientAsync_WithUnknownClient_ShouldReturnNull()
    {
        // Arrange
        var request = new ClientRequest
        {
            ClientId = "unknown-client",
            ClientCertificate = CreateCertificate("CN=Test Client"),
        };

        _clientInfoProviderMock
            .Setup(x => x.TryFindClientAsync("unknown-client"))
            .ReturnsAsync((ClientInfo?)null);

        // Act
        var result = await _authenticator.TryAuthenticateClientAsync(request);

        // Assert
        Assert.Null(result);
    }

    /// <summary>
    /// Verifies authentication fails when client uses different authentication method.
    /// </summary>
    [Theory]
    [InlineData(ClientAuthenticationMethods.ClientSecretBasic)]
    [InlineData(ClientAuthenticationMethods.ClientSecretPost)]
    [InlineData(ClientAuthenticationMethods.SelfSignedTlsClientAuth)]
    public async Task TryAuthenticateClientAsync_WithDifferentAuthMethod_ShouldReturnNull(string authMethod)
    {
        // Arrange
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
            .Setup(x => x.TryFindClientAsync("test-client"))
            .ReturnsAsync(client);

        // Act
        var result = await _authenticator.TryAuthenticateClientAsync(request);

        // Assert
        Assert.Null(result);
    }

    /// <summary>
    /// Verifies authentication fails when client has no TLS metadata configured.
    /// </summary>
    [Fact]
    public async Task TryAuthenticateClientAsync_WithNoTlsMetadata_ShouldReturnNull()
    {
        // Arrange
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
            .Setup(x => x.TryFindClientAsync("test-client"))
            .ReturnsAsync(client);

        // Act
        var result = await _authenticator.TryAuthenticateClientAsync(request);

        // Assert
        Assert.Null(result);
    }

    /// <summary>
    /// Once the client is found, a record names it as it is registered rather than as the request spelled it.
    /// </summary>
    [Theory]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public async Task TryAuthenticateClientAsync_ShouldRecordTheRegisteredClientId(bool hasMetadata, bool chained)
    {
        const string subjectDn = "CN=client.example.com";
        using var loggers = new RecordingLoggerFactory();
        var authenticator = new TlsMetadataClientAuthenticator(
            new Logger<TlsMetadataClientAuthenticator>(loggers),
            _clientInfoProviderMock.Object,
            Options.Create(new OidcOptions
            {
                TlsClientAuthCertificateAuthorities = chained ? [Authority.RootEncoded] : [],
            }));

        _clientInfoProviderMock
            .Setup(x => x.TryFindClientAsync("TEST-CLIENT"))
            .ReturnsAsync(new ClientInfo("test-client")
            {
                TokenEndpointAuthMethod = ClientAuthenticationMethods.TlsClientAuth,
                TlsClientAuth = hasMetadata ? new TlsClientAuthOptions { SubjectDn = subjectDn } : null,
            });

        await authenticator.TryAuthenticateClientAsync(new ClientRequest
        {
            ClientId = "TEST-CLIENT",
            ClientCertificate = CreateCertificate(subjectDn),
        });

        Assert.Contains("test-client", Assert.Single(loggers.Entries).Message, StringComparison.Ordinal);
    }

    /// <summary>
    /// Verifies authentication succeeds with matching Subject DN only.
    /// </summary>
    [Fact]
    public async Task TryAuthenticateClientAsync_WithMatchingSubjectDn_ShouldReturnClient()
    {
        // Arrange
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
            .Setup(x => x.TryFindClientAsync("test-client"))
            .ReturnsAsync(client);

        // Act
        var result = await _authenticator.TryAuthenticateClientAsync(request);

        // Assert
        Assert.NotNull(result);
        Assert.Equal(client, result);
    }

    /// <summary>
    /// Verifies authentication fails with non-matching Subject DN.
    /// </summary>
    [Fact]
    public async Task TryAuthenticateClientAsync_WithNonMatchingSubjectDn_ShouldReturnNull()
    {
        // Arrange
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
            .Setup(x => x.TryFindClientAsync("test-client"))
            .ReturnsAsync(client);

        // Act
        var result = await _authenticator.TryAuthenticateClientAsync(request);

        // Assert
        Assert.Null(result);
    }

    /// <summary>
    /// Verifies authentication succeeds with matching SAN DNS name.
    /// </summary>
    [Fact]
    public async Task TryAuthenticateClientAsync_WithMatchingSanDns_ShouldReturnClient()
    {
        // Arrange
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
            .Setup(x => x.TryFindClientAsync("test-client"))
            .ReturnsAsync(client);

        // Act
        var result = await _authenticator.TryAuthenticateClientAsync(request);

        // Assert
        Assert.NotNull(result);
        Assert.Equal(client, result);
    }

    /// <summary>
    /// Verifies authentication fails with non-matching SAN DNS name.
    /// </summary>
    [Fact]
    public async Task TryAuthenticateClientAsync_WithNonMatchingSanDns_ShouldReturnNull()
    {
        // Arrange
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
            .Setup(x => x.TryFindClientAsync("test-client"))
            .ReturnsAsync(client);

        // Act
        var result = await _authenticator.TryAuthenticateClientAsync(request);

        // Assert
        Assert.Null(result);
    }

    /// <summary>
    /// Verifies DNS name matching is case-insensitive.
    /// </summary>
    [Fact]
    public async Task TryAuthenticateClientAsync_WithDnsNameDifferentCase_ShouldReturnClient()
    {
        // Arrange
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
            .Setup(x => x.TryFindClientAsync("test-client"))
            .ReturnsAsync(client);

        // Act
        var result = await _authenticator.TryAuthenticateClientAsync(request);

        // Assert
        Assert.NotNull(result);
    }

    /// <summary>
    /// Verifies authentication succeeds with matching SAN URI.
    /// </summary>
    [Fact]
    public async Task TryAuthenticateClientAsync_WithMatchingSanUri_ShouldReturnClient()
    {
        // Arrange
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
            .Setup(x => x.TryFindClientAsync("test-client"))
            .ReturnsAsync(client);

        // Act
        var result = await _authenticator.TryAuthenticateClientAsync(request);

        // Assert
        Assert.NotNull(result);
        Assert.Equal(client, result);
    }

    /// <summary>
    /// Verifies authentication succeeds with matching SAN IP address.
    /// </summary>
    [Fact]
    public async Task TryAuthenticateClientAsync_WithMatchingSanIp_ShouldReturnClient()
    {
        // Arrange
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
            .Setup(x => x.TryFindClientAsync("test-client"))
            .ReturnsAsync(client);

        // Act
        var result = await _authenticator.TryAuthenticateClientAsync(request);

        // Assert
        Assert.NotNull(result);
        Assert.Equal(client, result);
    }

    /// <summary>
    /// Verifies authentication succeeds with IPv6 address.
    /// </summary>
    [Fact]
    public async Task TryAuthenticateClientAsync_WithMatchingIpv6_ShouldReturnClient()
    {
        // Arrange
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
            .Setup(x => x.TryFindClientAsync("test-client"))
            .ReturnsAsync(client);

        // Act
        var result = await _authenticator.TryAuthenticateClientAsync(request);

        // Assert
        Assert.NotNull(result);
    }

    /// <summary>
    /// Verifies authentication succeeds with matching SAN email address.
    /// </summary>
    [Fact]
    public async Task TryAuthenticateClientAsync_WithMatchingSanEmail_ShouldReturnClient()
    {
        // Arrange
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
            .Setup(x => x.TryFindClientAsync("test-client"))
            .ReturnsAsync(client);

        // Act
        var result = await _authenticator.TryAuthenticateClientAsync(request);

        // Assert
        Assert.NotNull(result);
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
        // The SAN builder refuses an email outside ASCII, so these bytes are encoded by hand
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
            .Setup(x => x.TryFindClientAsync("test-client"))
            .ReturnsAsync(client);

        var request = new ClientRequest { ClientId = "test-client", ClientCertificate = cert };

        return await _authenticator.TryAuthenticateClientAsync(request) is not null;
    }

    /// <summary>
    /// Verifies authentication succeeds with all metadata types matching.
    /// </summary>
    [Fact]
    public async Task TryAuthenticateClientAsync_WithAllMetadataMatching_ShouldReturnClient()
    {
        // Arrange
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
            .Setup(x => x.TryFindClientAsync("test-client"))
            .ReturnsAsync(client);

        // Act
        var result = await _authenticator.TryAuthenticateClientAsync(request);

        // Assert
        Assert.NotNull(result);
        Assert.Equal(client, result);
    }

    /// <summary>
    /// Verifies authentication fails when certificate has no SAN but SAN is required.
    /// </summary>
    [Fact]
    public async Task TryAuthenticateClientAsync_WithNoSanButSanRequired_ShouldReturnNull()
    {
        // Arrange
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
            .Setup(x => x.TryFindClientAsync("test-client"))
            .ReturnsAsync(client);

        // Act
        var result = await _authenticator.TryAuthenticateClientAsync(request);

        // Assert
        Assert.Null(result);
    }

    /// <summary>
    /// Verifies authentication fails when some required SAN entries are missing.
    /// All required entries must be present.
    /// </summary>
    [Fact]
    public async Task TryAuthenticateClientAsync_WithSomeSanEntriesMissing_ShouldReturnNull()
    {
        // Arrange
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
                SanDns = ["client.example.com", "www.example.com"], // Requires 2 but cert has only 1
            },
        };

        _clientInfoProviderMock
            .Setup(x => x.TryFindClientAsync("test-client"))
            .ReturnsAsync(client);

        // Act
        var result = await _authenticator.TryAuthenticateClientAsync(request);

        // Assert
        Assert.Null(result);
    }

    /// <summary>
    /// Verifies authentication succeeds when certificate has more SAN entries than required.
    /// Certificate can have additional entries not specified in requirements.
    /// </summary>
    [Fact]
    public async Task TryAuthenticateClientAsync_WithExtraSanEntries_ShouldReturnClient()
    {
        // Arrange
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
                SanDns = ["client.example.com"], // Requires only 1, cert has 3
            },
        };

        _clientInfoProviderMock
            .Setup(x => x.TryFindClientAsync("test-client"))
            .ReturnsAsync(client);

        // Act
        var result = await _authenticator.TryAuthenticateClientAsync(request);

        // Assert
        Assert.NotNull(result);
    }

    /// <summary>
    /// Creates a certificate with specified subject DN.
    /// </summary>
    private static X509Certificate2 CreateCertificate(string subjectName) => Authority.Issue(subjectName);

    /// <summary>
    /// Creates a certificate with specified Subject DN and SAN extension.
    /// </summary>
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

        return Authority.Issue(subjectName, request => request.CertificateExtensions.Add(sanBuilder.Build()));
    }
}
