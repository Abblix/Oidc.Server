// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Linq;
using System.Security.Cryptography;
using System.Threading.Tasks;
using System.Security.Cryptography.X509Certificates;
using Abblix.Jwt;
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

namespace Abblix.Oidc.Server.UnitTests.Features.ClientAuthentication;

public class TlsClientAuthenticatorTests
{
    private readonly Mock<ILogger<TlsClientAuthenticator>> _loggerMock;
    private readonly Mock<IClientInfoProvider> _clientInfoProviderMock;
    private readonly Mock<IClientKeysProvider> _clientKeysProviderMock;
    private readonly TlsClientAuthenticator _authenticator;

    public TlsClientAuthenticatorTests()
    {
        _loggerMock = new Mock<ILogger<TlsClientAuthenticator>>();
        _clientInfoProviderMock = new Mock<IClientInfoProvider>();
        _clientKeysProviderMock = new Mock<IClientKeysProvider>();

        _authenticator = new TlsClientAuthenticator(
            _loggerMock.Object,
            _clientKeysProviderMock.Object,
            TimeProvider.System);
    }

    [Fact]
    public void ClientAuthenticationMethodsSupported_ShouldContainSelfSignedTlsClientAuth()
    {
        var methods = _authenticator.ClientAuthenticationMethodsSupported;

        Assert.Contains(ClientAuthenticationMethods.SelfSignedTlsClientAuth, methods);
    }

    [Fact]
    public async Task TryAuthenticateClientAsync_WithNoCertificate_ShouldReturnNull()
    {
        var request = new ClientRequest
        {
            ClientId = "test-client",
            ClientCertificate = null,
        };

        var result = await _authenticator.TryAuthenticateClientAsync(SingleIssuer.Tenant, request, _clientInfoProviderMock.Object);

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
            ClientCertificate = CreateRsaCertificate(),
        };

        var result = await _authenticator.TryAuthenticateClientAsync(SingleIssuer.Tenant, request, _clientInfoProviderMock.Object);

        Assert.IsType<UnauthenticatedCallerError>(result.GetFailure());
    }

    [Fact]
    public async Task TryAuthenticateClientAsync_WithUnknownClient_ShouldReturnNull()
    {
        var request = new ClientRequest
        {
            ClientId = "unknown-client",
            ClientCertificate = CreateRsaCertificate(),
        };

        _clientInfoProviderMock
            .Setup(x => x.FindClientAsync(TestTenant.Matched, "unknown-client"))
            .ReturnsAsync(ClientAbsence.Unknown);

        var result = await _authenticator.TryAuthenticateClientAsync(SingleIssuer.Tenant, request, _clientInfoProviderMock.Object);

        Assert.IsType<UnauthenticatedCallerError>(result.GetFailure());
    }

    [Theory]
    [InlineData(ClientAuthenticationMethods.ClientSecretBasic)]
    [InlineData(ClientAuthenticationMethods.ClientSecretPost)]
    [InlineData(ClientAuthenticationMethods.ClientSecretJwt)]
    [InlineData(ClientAuthenticationMethods.PrivateKeyJwt)]
    [InlineData(ClientAuthenticationMethods.TlsClientAuth)]
    public async Task TryAuthenticateClientAsync_WithDifferentAuthMethod_ShouldReturnNull(string authMethod)
    {
        var request = new ClientRequest
        {
            ClientId = "test-client",
            ClientCertificate = CreateRsaCertificate(),
        };

        var client = new ClientInfo("test-client")
        {
            TokenEndpointAuthMethod = authMethod,
        };

        _clientInfoProviderMock
            .Setup(x => x.FindClientAsync(TestTenant.Matched, "test-client"))
            .ReturnsAsync(client);

        var result = await _authenticator.TryAuthenticateClientAsync(SingleIssuer.Tenant, request, _clientInfoProviderMock.Object);

        Assert.IsType<UnauthenticatedCallerError>(result.GetFailure());
    }

    [Fact]
    public async Task TryAuthenticateClientAsync_WithMatchingRsaCertificate_ShouldReturnClient()
    {
        var cert = CreateRsaCertificate();
        var certJwk = cert.ToJsonWebKey();

        var request = new ClientRequest
        {
            ClientId = "test-client",
            ClientCertificate = cert,
        };

        var client = new ClientInfo("test-client")
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.SelfSignedTlsClientAuth,
        };

        _clientInfoProviderMock
            .Setup(x => x.FindClientAsync(TestTenant.Matched, "test-client"))
            .ReturnsAsync(client);

        _clientKeysProviderMock
            .Setup(x => x.GetSigningKeys(client))
            .Returns(new[] { certJwk }.ToAsyncEnumerable());

        var result = await _authenticator.TryAuthenticateClientAsync(SingleIssuer.Tenant, request, _clientInfoProviderMock.Object);

        Assert.True(result.TryGetSuccess(out _));
        Assert.Equal(client, result);
    }

    [Fact]
    public async Task TryAuthenticateClientAsync_WithMatchingEcdsaCertificate_ShouldReturnClient()
    {
        var cert = CreateEcdsaCertificate();
        var certJwk = cert.ToJsonWebKey();

        var request = new ClientRequest
        {
            ClientId = "test-client",
            ClientCertificate = cert,
        };

        var client = new ClientInfo("test-client")
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.SelfSignedTlsClientAuth,
        };

        _clientInfoProviderMock
            .Setup(x => x.FindClientAsync(TestTenant.Matched, "test-client"))
            .ReturnsAsync(client);

        _clientKeysProviderMock
            .Setup(x => x.GetSigningKeys(client))
            .Returns(new[] { certJwk }.ToAsyncEnumerable());

        var result = await _authenticator.TryAuthenticateClientAsync(SingleIssuer.Tenant, request, _clientInfoProviderMock.Object);

        Assert.True(result.TryGetSuccess(out _));
        Assert.Equal(client, result);
    }

    [Fact]
    public async Task TryAuthenticateClientAsync_WithNonMatchingRsaCertificate_ShouldReturnNull()
    {
        var cert = CreateRsaCertificate();
        var differentCert = CreateRsaCertificate();
        var differentJwk = differentCert.ToJsonWebKey();

        var request = new ClientRequest
        {
            ClientId = "test-client",
            ClientCertificate = cert,
        };

        var client = new ClientInfo("test-client")
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.SelfSignedTlsClientAuth,
        };

        _clientInfoProviderMock
            .Setup(x => x.FindClientAsync(TestTenant.Matched, "test-client"))
            .ReturnsAsync(client);

        _clientKeysProviderMock
            .Setup(x => x.GetSigningKeys(client))
            .Returns(new[] { differentJwk }.ToAsyncEnumerable());

        var result = await _authenticator.TryAuthenticateClientAsync(SingleIssuer.Tenant, request, _clientInfoProviderMock.Object);

        Assert.False(result.TryGetSuccess(out _));
    }

    [Fact]
    public async Task TryAuthenticateClientAsync_WithNonMatchingEcdsaCertificate_ShouldReturnNull()
    {
        var cert = CreateEcdsaCertificate();
        var differentCert = CreateEcdsaCertificate();
        var differentJwk = differentCert.ToJsonWebKey();

        var request = new ClientRequest
        {
            ClientId = "test-client",
            ClientCertificate = cert,
        };

        var client = new ClientInfo("test-client")
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.SelfSignedTlsClientAuth,
        };

        _clientInfoProviderMock
            .Setup(x => x.FindClientAsync(TestTenant.Matched, "test-client"))
            .ReturnsAsync(client);

        _clientKeysProviderMock
            .Setup(x => x.GetSigningKeys(client))
            .Returns(new[] { differentJwk }.ToAsyncEnumerable());

        var result = await _authenticator.TryAuthenticateClientAsync(SingleIssuer.Tenant, request, _clientInfoProviderMock.Object);

        Assert.False(result.TryGetSuccess(out _));
    }

    [Fact]
    public async Task TryAuthenticateClientAsync_WithEmptyJwks_ShouldReturnNull()
    {
        var request = new ClientRequest
        {
            ClientId = "test-client",
            ClientCertificate = CreateRsaCertificate(),
        };

        var client = new ClientInfo("test-client")
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.SelfSignedTlsClientAuth,
        };

        _clientInfoProviderMock
            .Setup(x => x.FindClientAsync(TestTenant.Matched, "test-client"))
            .ReturnsAsync(client);

        _clientKeysProviderMock
            .Setup(x => x.GetSigningKeys(client))
            .Returns(AsyncEnumerable.Empty<JsonWebKey>());

        var result = await _authenticator.TryAuthenticateClientAsync(SingleIssuer.Tenant, request, _clientInfoProviderMock.Object);

        Assert.False(result.TryGetSuccess(out _));
    }

    [Fact]
    public async Task TryAuthenticateClientAsync_WithMatchingKeyAmongMultiple_ShouldReturnClient()
    {
        var cert = CreateRsaCertificate();
        var certJwk = cert.ToJsonWebKey();
        var otherJwk1 = CreateRsaCertificate().ToJsonWebKey();
        var otherJwk2 = CreateEcdsaCertificate().ToJsonWebKey();

        var request = new ClientRequest
        {
            ClientId = "test-client",
            ClientCertificate = cert,
        };

        var client = new ClientInfo("test-client")
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.SelfSignedTlsClientAuth,
        };

        _clientInfoProviderMock
            .Setup(x => x.FindClientAsync(TestTenant.Matched, "test-client"))
            .ReturnsAsync(client);

        _clientKeysProviderMock
            .Setup(x => x.GetSigningKeys(client))
            .Returns(new[] { otherJwk1, certJwk, otherJwk2 }.ToAsyncEnumerable());

        var result = await _authenticator.TryAuthenticateClientAsync(SingleIssuer.Tenant, request, _clientInfoProviderMock.Object);

        Assert.True(result.TryGetSuccess(out _));
        Assert.Equal(client, result);
    }

    [Fact]
    public async Task TryAuthenticateClientAsync_WithDifferentRsaModulus_ShouldReturnNull()
    {
        var cert = CreateRsaCertificate();
        var certJwk = (RsaJsonWebKey)cert.ToJsonWebKey();

        var differentJwk = new RsaJsonWebKey
        {
            Modulus = new byte[certJwk.Modulus!.Length],
            Exponent = certJwk.Exponent,
        };

        var request = new ClientRequest
        {
            ClientId = "test-client",
            ClientCertificate = cert,
        };

        var client = new ClientInfo("test-client")
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.SelfSignedTlsClientAuth,
        };

        _clientInfoProviderMock
            .Setup(x => x.FindClientAsync(TestTenant.Matched, "test-client"))
            .ReturnsAsync(client);

        _clientKeysProviderMock
            .Setup(x => x.GetSigningKeys(client))
            .Returns(new[] { differentJwk }.ToAsyncEnumerable());

        var result = await _authenticator.TryAuthenticateClientAsync(SingleIssuer.Tenant, request, _clientInfoProviderMock.Object);

        Assert.False(result.TryGetSuccess(out _));
    }

    [Fact]
    public async Task TryAuthenticateClientAsync_WithDifferentEcdsaCurve_ShouldReturnNull()
    {
        var cert = CreateEcdsaCertificate(ECCurve.NamedCurves.nistP256);
        var differentCert = CreateEcdsaCertificate(ECCurve.NamedCurves.nistP384);
        var differentJwk = differentCert.ToJsonWebKey();

        var request = new ClientRequest
        {
            ClientId = "test-client",
            ClientCertificate = cert,
        };

        var client = new ClientInfo("test-client")
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.SelfSignedTlsClientAuth,
        };

        _clientInfoProviderMock
            .Setup(x => x.FindClientAsync(TestTenant.Matched, "test-client"))
            .ReturnsAsync(client);

        _clientKeysProviderMock
            .Setup(x => x.GetSigningKeys(client))
            .Returns(new[] { differentJwk }.ToAsyncEnumerable());

        var result = await _authenticator.TryAuthenticateClientAsync(SingleIssuer.Tenant, request, _clientInfoProviderMock.Object);

        Assert.False(result.TryGetSuccess(out _));
    }

    // RFC 8705 section 2.2 leaves a self-signed certificate's chain unvalidated, so its validity period is what counts
    [Theory]
    [InlineData(-2, -1, false)]
    [InlineData(1, 2, false)]
    [InlineData(-1, 1, true)]
    public async Task ACertificateOutsideItsValidityPeriod_IsRefused(int notBeforeDays, int notAfterDays, bool accepted)
    {
        using var key = RSA.Create(2048);
        var now = TimeProvider.System.GetUtcNow();
        using var cert = new CertificateRequest("CN=test-client", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            .CreateSelfSigned(now.AddDays(notBeforeDays), now.AddDays(notAfterDays));
        var client = new ClientInfo("test-client") { TokenEndpointAuthMethod = ClientAuthenticationMethods.SelfSignedTlsClientAuth };
        _clientInfoProviderMock.Setup(x => x.FindClientAsync(TestTenant.Matched, "test-client")).ReturnsAsync(client);
        _clientKeysProviderMock.Setup(x => x.GetSigningKeys(client)).Returns(new[] { cert.ToJsonWebKey() }.ToAsyncEnumerable());

        var result = await _authenticator.TryAuthenticateClientAsync(
            SingleIssuer.Tenant, new ClientRequest { ClientId = "test-client", ClientCertificate = cert }, _clientInfoProviderMock.Object);

        Assert.Equal(accepted, result.TryGetSuccess(out _));
    }

    // A key type no client key is compared with is an invalid credential, not a failed request
    [Fact]
    public async Task ACertificateWithAnUnsupportedKeyType_IsRefused()
    {
        using var key = DSA.Create(2048);
        using var signer = RSA.Create(2048);
        var now = TimeProvider.System.GetUtcNow();
        var subject = new X500DistinguishedName("CN=test-client");
        using var cert = new CertificateRequest(subject, new PublicKey(key), HashAlgorithmName.SHA256).Create(
            subject,
            X509SignatureGenerator.CreateForRSA(signer, RSASignaturePadding.Pkcs1),
            now.AddDays(-1),
            now.AddDays(1),
            [1]);
        var client = new ClientInfo("test-client") { TokenEndpointAuthMethod = ClientAuthenticationMethods.SelfSignedTlsClientAuth };
        _clientInfoProviderMock.Setup(x => x.FindClientAsync(TestTenant.Matched, "test-client")).ReturnsAsync(client);

        var result = await _authenticator.TryAuthenticateClientAsync(
            SingleIssuer.Tenant, new ClientRequest { ClientId = "test-client", ClientCertificate = cert }, _clientInfoProviderMock.Object);

        Assert.Same(ClientAuthenticationFailures.InvalidCredential, result.GetFailure());
    }

    private static X509Certificate2 CreateRsaCertificate()
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest(
            "CN=Test Client",
            rsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);

        var certificate = request.CreateSelfSigned(
            TimeProvider.System.GetUtcNow().AddDays(-1),
            TimeProvider.System.GetUtcNow().AddDays(365));

        return certificate;
    }

    private static X509Certificate2 CreateEcdsaCertificate(ECCurve? curve = null)
    {
        using var ecdsa = ECDsa.Create(curve ?? ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest(
            "CN=Test Client",
            ecdsa,
            HashAlgorithmName.SHA256);

        var certificate = request.CreateSelfSigned(
            TimeProvider.System.GetUtcNow().AddDays(-1),
            TimeProvider.System.GetUtcNow().AddDays(365));

        return certificate;
    }

    [Fact]
    public async Task NoCertificate_PresentsNoCredential()
    {
        var result = await _authenticator.TryAuthenticateClientAsync(
            SingleIssuer.Tenant, new ClientRequest { ClientId = "client" }, _clientInfoProviderMock.Object);

        Assert.IsType<UnauthenticatedCallerError>(result.GetFailure());
    }

    // RFC 8705 sections 2 and 4: a certificate is a credential only for a mutual-TLS client, and only binds the tokens
    // of any other, so it does not count as a second method
    [Theory]
    [InlineData(ClientAuthenticationMethods.ClientSecretBasic)]
    [InlineData(ClientAuthenticationMethods.ClientSecretPost)]
    [InlineData(ClientAuthenticationMethods.ClientSecretJwt)]
    [InlineData(ClientAuthenticationMethods.PrivateKeyJwt)]
    [InlineData(ClientAuthenticationMethods.None)]
    [InlineData(ClientAuthenticationMethods.TlsClientAuth)]
    public async Task CertificateOfAClientRegisteredForAnotherMethod_PresentsNoCredential(string authMethod)
    {
        var request = new ClientRequest { ClientId = "test-client", ClientCertificate = CreateRsaCertificate() };
        _clientInfoProviderMock
            .Setup(x => x.FindClientAsync(TestTenant.Matched, "test-client"))
            .ReturnsAsync(new ClientInfo("test-client") { TokenEndpointAuthMethod = authMethod });

        Assert.Empty(await _authenticator.FindPresentedCredentialsAsync(SingleIssuer.Tenant, request, _clientInfoProviderMock.Object));
        var result = await _authenticator.TryAuthenticateClientAsync(SingleIssuer.Tenant, request, _clientInfoProviderMock.Object);
        Assert.IsType<UnauthenticatedCallerError>(result.GetFailure());
    }

    [Fact]
    public async Task CertificateOfAClientRegisteredForThisMethod_IsPresented()
    {
        var request = new ClientRequest { ClientId = "test-client", ClientCertificate = CreateRsaCertificate() };
        _clientInfoProviderMock
            .Setup(x => x.FindClientAsync(TestTenant.Matched, "test-client"))
            .ReturnsAsync(new ClientInfo("test-client") { TokenEndpointAuthMethod = ClientAuthenticationMethods.SelfSignedTlsClientAuth });

        Assert.Equal(
            [nameof(ClientRequest.ClientCertificate)],
            await _authenticator.FindPresentedCredentialsAsync(SingleIssuer.Tenant, request, _clientInfoProviderMock.Object));
    }

    // RFC 8705 section 2 has the client include client_id with mutual-TLS client authentication
    [Fact]
    public async Task CertificateWithoutClientId_IsNotPresented()
    {
        var request = new ClientRequest { ClientCertificate = CreateRsaCertificate() };

        Assert.Empty(await _authenticator.FindPresentedCredentialsAsync(SingleIssuer.Tenant, request, _clientInfoProviderMock.Object));
    }

    [Fact]
    public async Task CertificateOfAnUnknownClient_IsNotPresented()
    {
        var request = new ClientRequest { ClientId = "unknown-client", ClientCertificate = CreateRsaCertificate() };
        _clientInfoProviderMock
            .Setup(x => x.FindClientAsync(TestTenant.Matched, "unknown-client"))
            .ReturnsAsync(ClientAbsence.Unknown);

        Assert.Empty(await _authenticator.FindPresentedCredentialsAsync(SingleIssuer.Tenant, request, _clientInfoProviderMock.Object));
    }
}
