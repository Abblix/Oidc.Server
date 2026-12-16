// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Linq;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ClientAuthentication;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Model;
using Microsoft.Extensions.Logging;
using Moq;
using System;
using Xunit;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Utils;
using Abblix.Oidc.Server.Common;

namespace Abblix.Oidc.Server.UnitTests.Features.ClientAuthentication;

public class NoneClientAuthenticatorTests
{
    private const string PublicClientId = "public_client_123";
    private const string ConfidentialClientId = "confidential_client_456";

    public NoneClientAuthenticatorTests()
    {
    }

    [Fact]
    public async Task ValidPublicClient_ShouldAuthenticate()
    {
        var (authenticator, mocks) = CreateAuthenticator();

        var clientInfo = CreatePublicClientInfo(PublicClientId);
        mocks.ClientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, PublicClientId))
            .ReturnsAsync(clientInfo);

        var request = new ClientRequest
        {
            ClientId = PublicClientId
        };

        var result = await authenticator.TryAuthenticateClientAsync(SingleIssuer.Tenant, request, mocks.ClientInfoProvider.Object);

        Assert.True(result.TryGetSuccess(out _));
        Assert.Equal(PublicClientId, result.GetSuccess().ClientId);
        Assert.Equal(ClientType.Public, result.GetSuccess().ClientType);
    }

    [Fact]
    public async Task AClientRegisteredOnlyAtAnotherTenant_IsRefused()
    {
        var acme = new TenantDefinition { Id = "acme", Issuer = new Uri("https://auth.example.com/acme") };
        var globex = new TenantDefinition { Id = "globex", Issuer = new Uri("https://auth.example.com/globex") };
        var (authenticator, mocks) = CreateAuthenticator();
        mocks.ClientInfoProvider
            .Setup(p => p.FindClientAsync(It.IsAny<TenantDefinition>(), PublicClientId))
            .ReturnsAsync((TenantDefinition tenant, string _) =>
                tenant.Id == globex.Id ? CreatePublicClientInfo(PublicClientId) : ClientAbsence.Unknown);
        var request = new ClientRequest { ClientId = PublicClientId };

        Assert.False((await authenticator.TryAuthenticateClientAsync(acme, request, mocks.ClientInfoProvider.Object)).TryGetSuccess(out _));
        Assert.True((await authenticator.TryAuthenticateClientAsync(globex, request, mocks.ClientInfoProvider.Object)).TryGetSuccess(out _));
    }

    [Fact]
    public async Task MissingClientId_ShouldReturnNull()
    {
        var (authenticator, mocks) = CreateAuthenticator();
        var request = new ClientRequest();

        var result = await authenticator.TryAuthenticateClientAsync(SingleIssuer.Tenant, request, mocks.ClientInfoProvider.Object);

        Assert.False(result.TryGetSuccess(out _));
    }

    [Fact]
    public async Task EmptyClientId_ShouldReturnNull()
    {
        var (authenticator, mocks) = CreateAuthenticator();
        var request = new ClientRequest
        {
            ClientId = string.Empty
        };

        var result = await authenticator.TryAuthenticateClientAsync(SingleIssuer.Tenant, request, mocks.ClientInfoProvider.Object);

        Assert.False(result.TryGetSuccess(out _));
    }

    [Fact]
    public async Task WhitespaceClientId_ShouldReturnNull()
    {
        var (authenticator, mocks) = CreateAuthenticator();
        var request = new ClientRequest
        {
            ClientId = "   "
        };

        var result = await authenticator.TryAuthenticateClientAsync(SingleIssuer.Tenant, request, mocks.ClientInfoProvider.Object);

        Assert.False(result.TryGetSuccess(out _));
    }

    [Fact]
    public async Task ClientNotFound_ShouldReturnNull()
    {
        var (authenticator, mocks) = CreateAuthenticator();

        mocks.ClientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, PublicClientId))
            .ReturnsAsync(ClientAbsence.Unknown);

        var request = new ClientRequest
        {
            ClientId = PublicClientId
        };

        var result = await authenticator.TryAuthenticateClientAsync(SingleIssuer.Tenant, request, mocks.ClientInfoProvider.Object);

        Assert.False(result.TryGetSuccess(out _));
    }

    [Fact]
    public async Task ConfidentialClient_ShouldReturnNull()
    {
        var (authenticator, mocks) = CreateAuthenticator();

        var clientInfo = new ClientInfo(ConfidentialClientId)
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretPost
        };
        mocks.ClientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, ConfidentialClientId))
            .ReturnsAsync(clientInfo);

        var request = new ClientRequest
        {
            ClientId = ConfidentialClientId
        };

        var result = await authenticator.TryAuthenticateClientAsync(SingleIssuer.Tenant, request, mocks.ClientInfoProvider.Object);

        Assert.False(result.TryGetSuccess(out _));
    }

    [Fact]
    public async Task PublicClientWithSecretInRequest_ShouldAuthenticateIgnoringSecret()
    {
        var (authenticator, mocks) = CreateAuthenticator();

        var clientInfo = CreatePublicClientInfo(PublicClientId);
        mocks.ClientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, PublicClientId))
            .ReturnsAsync(clientInfo);

        var request = new ClientRequest
        {
            ClientId = PublicClientId,
            ClientSecret = "ignored_secret"
        };

        var result = await authenticator.TryAuthenticateClientAsync(SingleIssuer.Tenant, request, mocks.ClientInfoProvider.Object);

        Assert.True(result.TryGetSuccess(out _));
        Assert.Equal(PublicClientId, result.GetSuccess().ClientId);
    }

    [Fact]
    public void ClientAuthenticationMethodsSupported_ShouldReturnNone()
    {
        var (authenticator, _) = CreateAuthenticator();

        var methods = authenticator.ClientAuthenticationMethodsSupported.ToArray();

        Assert.Single(methods);
        Assert.Equal(ClientAuthenticationMethods.None, methods[0]);
    }

    private (NoneClientAuthenticator authenticator, Mocks mocks) CreateAuthenticator()
    {
        var logger = new Mock<ILogger<NoneClientAuthenticator>>();
        var clientInfoProvider = new Mock<IClientInfoProvider>(MockBehavior.Strict);

        var authenticator = new NoneClientAuthenticator(
            logger.Object);

        var mocks = new Mocks
        {
            Logger = logger,
            ClientInfoProvider = clientInfoProvider,
        };

        return (authenticator, mocks);
    }

    private ClientInfo CreatePublicClientInfo(string clientId)
    {
        return new ClientInfo(clientId)
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.None
        };
    }

    private sealed class Mocks
    {
        public Mock<ILogger<NoneClientAuthenticator>> Logger { get; init; } = null!;
        public Mock<IClientInfoProvider> ClientInfoProvider { get; init; } = null!;
    }

    [Fact]
    public async Task AConfidentialClientNamedAlone_PresentsNoCredential()
    {
        var (authenticator, mocks) = CreateAuthenticator();
        mocks.ClientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, "confidential"))
            .ReturnsAsync(new ClientInfo("confidential") { TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretPost });

        var result = await authenticator.TryAuthenticateClientAsync(
            SingleIssuer.Tenant, new ClientRequest { ClientId = "confidential" }, mocks.ClientInfoProvider.Object);

        Assert.IsType<UnauthenticatedCallerError>(result.GetFailure());
    }
}
