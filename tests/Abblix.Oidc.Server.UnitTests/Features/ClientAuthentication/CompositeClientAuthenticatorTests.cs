// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Linq;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ClientAuthentication;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.Features.Hashing;
using Microsoft.Extensions.Logging.Abstractions;
using Moq;
using Xunit;
using Abblix.Utils;
using Abblix.Oidc.Server.Common;

namespace Abblix.Oidc.Server.UnitTests.Features.ClientAuthentication;

public class CompositeClientAuthenticatorTests
{
    private static readonly IClientInfoProvider Clients = new Mock<IClientInfoProvider>().Object;

    [Fact]
    public async Task TryAuthenticateClientAsync_WithNoAuthenticators_ShouldReturnNull()
    {
        var composite = CreateCompositeAuthenticator();
        var request = new ClientRequest();

        var result = await composite.TryAuthenticateClientAsync(SingleIssuer.Tenant, request, Clients);

        Assert.False(result.TryGetSuccess(out _));
    }

    [Fact]
    public async Task TryAuthenticateClientAsync_WithSingleSuccessfulAuthenticator_ShouldReturnClientInfo()
    {
        var clientInfo = new ClientInfo("test-client");
        var authenticator = Presenting();
        authenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .ReturnsAsync(clientInfo);

        var composite = CreateCompositeAuthenticator(authenticator.Object);
        var request = new ClientRequest();

        var result = await composite.TryAuthenticateClientAsync(SingleIssuer.Tenant, request, Clients);

        Assert.True(result.TryGetSuccess(out _));
        Assert.Equal("test-client", result.GetSuccess().ClientId);
        authenticator.Verify(a => a.TryAuthenticateClientAsync(TestTenant.Matched, request, Clients), Times.Once);
    }

    [Fact]
    public async Task TryAuthenticateClientAsync_WithSingleFailingAuthenticator_ShouldReturnNull()
    {
        var authenticator = Presenting();
        authenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .ReturnsAsync(ClientAuthenticationFailures.InvalidCredential);

        var composite = CreateCompositeAuthenticator(authenticator.Object);
        var request = new ClientRequest();

        var result = await composite.TryAuthenticateClientAsync(SingleIssuer.Tenant, request, Clients);

        Assert.False(result.TryGetSuccess(out _));
        authenticator.Verify(a => a.TryAuthenticateClientAsync(TestTenant.Matched, request, Clients), Times.Once);
    }

    [Fact]
    public async Task TryAuthenticateClientAsync_WithFirstSucceeding_ShouldNotCallSecond()
    {
        var clientInfo = new ClientInfo("test-client");

        var firstAuthenticator = Presenting();
        firstAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .ReturnsAsync(clientInfo);

        var secondAuthenticator = Presenting();

        var composite = CreateCompositeAuthenticator(firstAuthenticator.Object, secondAuthenticator.Object);
        var request = new ClientRequest();

        var result = await composite.TryAuthenticateClientAsync(SingleIssuer.Tenant, request, Clients);

        Assert.True(result.TryGetSuccess(out _));
        Assert.Equal("test-client", result.GetSuccess().ClientId);
        firstAuthenticator.Verify(a => a.TryAuthenticateClientAsync(TestTenant.Matched, request, Clients), Times.Once);
        secondAuthenticator.Verify(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()), Times.Never);
    }

    [Fact]
    public async Task TryAuthenticateClientAsync_WithFirstFailingSecondSucceeding_ShouldReturnFromSecond()
    {
        var clientInfo = new ClientInfo("test-client-2");

        var firstAuthenticator = Presenting();
        firstAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .ReturnsAsync(ClientAuthenticationFailures.InvalidCredential);

        var secondAuthenticator = Presenting();
        secondAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .ReturnsAsync(clientInfo);

        var composite = CreateCompositeAuthenticator(firstAuthenticator.Object, secondAuthenticator.Object);
        var request = new ClientRequest();

        var result = await composite.TryAuthenticateClientAsync(SingleIssuer.Tenant, request, Clients);

        Assert.True(result.TryGetSuccess(out _));
        Assert.Equal("test-client-2", result.GetSuccess().ClientId);
        firstAuthenticator.Verify(a => a.TryAuthenticateClientAsync(TestTenant.Matched, request, Clients), Times.Once);
        secondAuthenticator.Verify(a => a.TryAuthenticateClientAsync(TestTenant.Matched, request, Clients), Times.Once);
    }

    [Fact]
    public async Task TryAuthenticateClientAsync_WithAllFailing_ShouldReturnNull()
    {
        var firstAuthenticator = Presenting();
        firstAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .ReturnsAsync(ClientAuthenticationFailures.InvalidCredential);

        var secondAuthenticator = Presenting();
        secondAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .ReturnsAsync(ClientAuthenticationFailures.InvalidCredential);

        var thirdAuthenticator = Presenting();
        thirdAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .ReturnsAsync(ClientAuthenticationFailures.InvalidCredential);

        var composite = CreateCompositeAuthenticator(
            firstAuthenticator.Object,
            secondAuthenticator.Object,
            thirdAuthenticator.Object);
        var request = new ClientRequest();

        var result = await composite.TryAuthenticateClientAsync(SingleIssuer.Tenant, request, Clients);

        Assert.False(result.TryGetSuccess(out _));
        firstAuthenticator.Verify(a => a.TryAuthenticateClientAsync(TestTenant.Matched, request, Clients), Times.Once);
        secondAuthenticator.Verify(a => a.TryAuthenticateClientAsync(TestTenant.Matched, request, Clients), Times.Once);
        thirdAuthenticator.Verify(a => a.TryAuthenticateClientAsync(TestTenant.Matched, request, Clients), Times.Once);
    }

    [Fact]
    public void ClientAuthenticationMethodsSupported_ShouldAggregateAllMethods()
    {
        var firstAuthenticator = new Mock<IClientAuthenticator>();
        firstAuthenticator
            .Setup(a => a.ClientAuthenticationMethodsSupported)
            .Returns([ClientAuthenticationMethods.ClientSecretBasic, ClientAuthenticationMethods.ClientSecretPost]);

        var secondAuthenticator = new Mock<IClientAuthenticator>();
        secondAuthenticator
            .Setup(a => a.ClientAuthenticationMethodsSupported)
            .Returns([ClientAuthenticationMethods.PrivateKeyJwt]);

        var composite = CreateCompositeAuthenticator(firstAuthenticator.Object, secondAuthenticator.Object);

        var methods = composite.ClientAuthenticationMethodsSupported.ToArray();

        Assert.Equal(3, methods.Length);
        Assert.Contains(ClientAuthenticationMethods.ClientSecretBasic, methods);
        Assert.Contains(ClientAuthenticationMethods.ClientSecretPost, methods);
        Assert.Contains(ClientAuthenticationMethods.PrivateKeyJwt, methods);
    }

    [Fact]
    public void ClientAuthenticationMethodsSupported_WithNoAuthenticators_ShouldReturnEmpty()
    {
        var composite = CreateCompositeAuthenticator();

        var methods = composite.ClientAuthenticationMethodsSupported.ToArray();

        Assert.Empty(methods);
    }

    [Fact]
    public void ClientAuthenticationMethodsSupported_WithDuplicateMethods_ShouldIncludeDuplicates()
    {
        var firstAuthenticator = new Mock<IClientAuthenticator>();
        firstAuthenticator
            .Setup(a => a.ClientAuthenticationMethodsSupported)
            .Returns([ClientAuthenticationMethods.ClientSecretBasic]);

        var secondAuthenticator = new Mock<IClientAuthenticator>();
        secondAuthenticator
            .Setup(a => a.ClientAuthenticationMethodsSupported)
            .Returns([ClientAuthenticationMethods.ClientSecretBasic]);

        var composite = CreateCompositeAuthenticator(firstAuthenticator.Object, secondAuthenticator.Object);

        var methods = composite.ClientAuthenticationMethodsSupported.ToArray();

        Assert.Equal(2, methods.Length);
        Assert.All(methods, m => Assert.Equal(ClientAuthenticationMethods.ClientSecretBasic, m));
    }

    [Fact]
    public async Task TryAuthenticateClientAsync_ShouldRespectAuthenticatorOrder()
    {
        var callOrder = new System.Collections.Generic.List<int>();

        var firstAuthenticator = Presenting();
        firstAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .ReturnsAsync(ClientAuthenticationFailures.InvalidCredential)
            .Callback(() => callOrder.Add(1));

        var secondAuthenticator = Presenting();
        secondAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .ReturnsAsync(ClientAuthenticationFailures.InvalidCredential)
            .Callback(() => callOrder.Add(2));

        var thirdAuthenticator = Presenting();
        thirdAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .ReturnsAsync(ClientAuthenticationFailures.InvalidCredential)
            .Callback(() => callOrder.Add(3));

        var composite = CreateCompositeAuthenticator(
            firstAuthenticator.Object,
            secondAuthenticator.Object,
            thirdAuthenticator.Object);
        var request = new ClientRequest();

        await composite.TryAuthenticateClientAsync(SingleIssuer.Tenant, request, Clients);

        Assert.Equal(new[] { 1, 2, 3 }, callOrder);
    }

    [Fact]
    public async Task TryAuthenticateClientAsync_ShouldPassSameRequestToAllAuthenticators()
    {
        var capturedRequests = new System.Collections.Generic.List<ClientRequest>();

        var firstAuthenticator = Presenting();
        firstAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .ReturnsAsync((TenantDefinition _, ClientRequest r, IClientInfoProvider _) =>
            {
                capturedRequests.Add(r);
                return ClientAuthenticationFailures.NoCredential;
            });

        var secondAuthenticator = Presenting();
        secondAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .ReturnsAsync((TenantDefinition _, ClientRequest r, IClientInfoProvider _) =>
            {
                capturedRequests.Add(r);
                return ClientAuthenticationFailures.NoCredential;
            });

        var composite = CreateCompositeAuthenticator(firstAuthenticator.Object, secondAuthenticator.Object);
        var request = new ClientRequest { ClientId = "test-client" };

        await composite.TryAuthenticateClientAsync(SingleIssuer.Tenant, request, Clients);

        Assert.Equal(2, capturedRequests.Count);
        Assert.Same(request, capturedRequests[0]);
        Assert.Same(request, capturedRequests[1]);
    }

    private static IClientAuthenticator CreateCompositeAuthenticator(params IClientAuthenticator[] authenticators)
    {
        var type = typeof(IClientAuthenticator).Assembly.GetTypes()
            .First(t => t.Name == "CompositeClientAuthenticator");

        return (IClientAuthenticator)Activator.CreateInstance(type, [authenticators])!;
    }

    private static IClientAuthenticator Answering(Abblix.Utils.Result<ClientInfo, OidcError> answer)
    {
        var authenticator = new Mock<IClientAuthenticator>();
        authenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .ReturnsAsync(answer);
        return authenticator.Object;
    }

    [Fact]
    public async Task TheThreeAnswers_Combine()
    {
        var client = new ClientInfo("test-client");
        var none = ClientAuthenticationFailures.NoCredential;
        var refused = ClientAuthenticationFailures.InvalidCredential;

        var allNone = await CreateCompositeAuthenticator(Answering(none), Answering(none))
            .TryAuthenticateClientAsync(SingleIssuer.Tenant, new ClientRequest(), Clients);
        var oneRefused = await CreateCompositeAuthenticator(Answering(none), Answering(refused), Answering(none))
            .TryAuthenticateClientAsync(SingleIssuer.Tenant, new ClientRequest(), Clients);
        var oneAuthenticates = await CreateCompositeAuthenticator(Answering(refused), Answering(client))
            .TryAuthenticateClientAsync(SingleIssuer.Tenant, new ClientRequest(), Clients);

        Assert.Same(none, allNone.GetFailure());
        Assert.Same(refused, oneRefused.GetFailure());
        Assert.Same(client, oneAuthenticates.GetSuccess());
    }

    private static Mock<IClientAuthenticator> Presenting(params string[] places)
    {
        var authenticator = new Mock<IClientAuthenticator>(MockBehavior.Strict);
        authenticator
            .Setup(a => a.FindPresentedCredentialsAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .ReturnsAsync(places);
        return authenticator;
    }

    // RFC 6749 section 2.3 forbids more than one authentication method in a request; the strict mocks would throw
    // if authentication were attempted
    [Fact]
    public async Task CredentialsInTwoPlaces_AreRefusedBeforeAnyIsChecked()
    {
        var header = Presenting(nameof(ClientRequest.AuthorizationHeaderLines));
        var body = Presenting(nameof(ClientRequest.ClientSecret));
        var none = Presenting();

        var result = await CreateCompositeAuthenticator(none.Object, header.Object, body.Object)
            .TryAuthenticateClientAsync(SingleIssuer.Tenant, new ClientRequest(), Clients);

        Assert.Same(ClientAuthenticationFailures.MoreThanOneMethod, result.GetFailure());
        Assert.Equal(ErrorCodes.InvalidRequest, result.GetFailure().Error);
    }

    [Fact]
    public async Task OnePlaceNamedByTwoAuthenticators_IsOneMethod()
    {
        var client = new ClientInfo("test-client");
        var first = Presenting(nameof(ClientRequest.ClientAssertion));
        first
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .ReturnsAsync(ClientAuthenticationFailures.InvalidCredential);
        var second = Presenting(nameof(ClientRequest.ClientAssertion));
        second
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .ReturnsAsync(client);

        var composite = CreateCompositeAuthenticator(first.Object, second.Object);
        var result = await composite.TryAuthenticateClientAsync(SingleIssuer.Tenant, new ClientRequest(), Clients);

        Assert.Same(client, result.GetSuccess());
        Assert.Equal(
            [nameof(ClientRequest.ClientAssertion)],
            await composite.FindPresentedCredentialsAsync(SingleIssuer.Tenant, new ClientRequest(), Clients));
    }

    // RFC 8705 section 2 makes the certificate the credential of a tls_client_auth client
    [Fact]
    public async Task CertificateOfAMutualTlsClientBesideABodySecret_IsMoreThanOneMethod()
    {
        var clients = new Mock<IClientInfoProvider>();
        clients
            .Setup(x => x.FindClientAsync(TestTenant.Matched, "tls-client"))
            .ReturnsAsync(new ClientInfo("tls-client") { TokenEndpointAuthMethod = ClientAuthenticationMethods.TlsClientAuth });
        using var key = System.Security.Cryptography.RSA.Create(2048);
        using var certificate = new System.Security.Cryptography.X509Certificates.CertificateRequest(
                "CN=tls-client",
                key,
                System.Security.Cryptography.HashAlgorithmName.SHA256,
                System.Security.Cryptography.RSASignaturePadding.Pkcs1)
            .CreateSelfSigned(TimeProvider.System.GetUtcNow().AddDays(-1), TimeProvider.System.GetUtcNow().AddDays(1));

        var composite = CreateCompositeAuthenticator(
            new ClientSecretPostAuthenticator(
                NullLogger<ClientSecretPostAuthenticator>.Instance,
                TimeProvider.System,
                new Mock<IHashService>().Object),
            new TlsMetadataClientAuthenticator(NullLogger<TlsMetadataClientAuthenticator>.Instance, TimeProvider.System));

        var result = await composite.TryAuthenticateClientAsync(
            SingleIssuer.Tenant,
            new ClientRequest { ClientId = "tls-client", ClientSecret = "secret", ClientCertificate = certificate },
            clients.Object);

        Assert.Same(ClientAuthenticationFailures.MoreThanOneMethod, result.GetFailure());
    }

    // Composed in the order the server registers these authenticators, the none one first
    private static IClientAuthenticator PublicClientComposite(out ClientInfo publicClient, out IClientInfoProvider store)
    {
        var client = new ClientInfo("public-client") { TokenEndpointAuthMethod = ClientAuthenticationMethods.None };
        publicClient = client;
        var clients = new Mock<IClientInfoProvider>();
        clients
            .Setup(x => x.FindClientAsync(TestTenant.Matched, client.ClientId))
            .ReturnsAsync(client);
        store = clients.Object;

        return CreateCompositeAuthenticator(
            new NoneClientAuthenticator(NullLogger<NoneClientAuthenticator>.Instance),
            new ClientSecretPostAuthenticator(
                NullLogger<ClientSecretPostAuthenticator>.Instance,
                TimeProvider.System,
                new Mock<IHashService>().Object),
            new ClientSecretBasicAuthenticator(
                NullLogger<ClientSecretBasicAuthenticator>.Instance,
                TimeProvider.System,
                new Mock<IHashService>().Object),
            new TlsMetadataClientAuthenticator(NullLogger<TlsMetadataClientAuthenticator>.Instance, TimeProvider.System));
    }

    // A public client presenting a credential uses a method it is not registered for, which RFC 6749 section 5.2
    // answers invalid_client, so the client_id alone does not authenticate it
    [Fact]
    public async Task PublicClientPresentingABodySecret_IsRefused()
    {
        var composite = PublicClientComposite(out var publicClient, out var store);

        var result = await composite.TryAuthenticateClientAsync(
            SingleIssuer.Tenant,
            new ClientRequest { ClientId = publicClient.ClientId, ClientSecret = "wrong-secret" },
            store);

        Assert.Same(ClientAuthenticationFailures.InvalidCredential, result.GetFailure());
    }

    [Fact]
    public async Task PublicClientPresentingABasicHeader_IsRefused()
    {
        var composite = PublicClientComposite(out var publicClient, out var store);
        var credentials = Convert.ToBase64String(
            System.Text.Encoding.UTF8.GetBytes($"{publicClient.ClientId}:wrong-secret"));

        var result = await composite.TryAuthenticateClientAsync(
            SingleIssuer.Tenant,
            new ClientRequest
            {
                ClientId = publicClient.ClientId,
                AuthorizationHeaderLines = [$"{TokenTypes.Basic} {credentials}"],
            },
            store);

        Assert.Same(ClientAuthenticationFailures.InvalidCredential, result.GetFailure());
    }

    [Fact]
    public async Task AuthenticatorShownNoPresentedCredential_DoesNotDecide()
    {
        var reader = Presenting(nameof(ClientRequest.ClientAssertion));
        reader
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .ReturnsAsync(ClientAuthenticationFailures.InvalidCredential);

        // Strict and set up for no authentication: it would throw if asked
        var bystander = Presenting();

        var result = await CreateCompositeAuthenticator(bystander.Object, reader.Object)
            .TryAuthenticateClientAsync(SingleIssuer.Tenant, new ClientRequest(), Clients);

        Assert.Same(ClientAuthenticationFailures.InvalidCredential, result.GetFailure());
    }

    // RFC 8705 section 4 binds tokens to a certificate without mutual-TLS client authentication, so a public client
    // is served beside a certificate too
    [Fact]
    public async Task PublicClientPresentingNoCredential_IsServed()
    {
        var composite = PublicClientComposite(out var publicClient, out var store);
        using var key = System.Security.Cryptography.RSA.Create(2048);
        using var certificate = new System.Security.Cryptography.X509Certificates.CertificateRequest(
                "CN=public-client",
                key,
                System.Security.Cryptography.HashAlgorithmName.SHA256,
                System.Security.Cryptography.RSASignaturePadding.Pkcs1)
            .CreateSelfSigned(TimeProvider.System.GetUtcNow().AddDays(-1), TimeProvider.System.GetUtcNow().AddDays(1));

        var alone = await composite.TryAuthenticateClientAsync(
            SingleIssuer.Tenant, new ClientRequest { ClientId = publicClient.ClientId }, store);
        var besideACertificate = await composite.TryAuthenticateClientAsync(
            SingleIssuer.Tenant,
            new ClientRequest { ClientId = publicClient.ClientId, ClientCertificate = certificate },
            store);

        Assert.Same(publicClient, alone.GetSuccess());
        Assert.Same(publicClient, besideACertificate.GetSuccess());
    }
}
