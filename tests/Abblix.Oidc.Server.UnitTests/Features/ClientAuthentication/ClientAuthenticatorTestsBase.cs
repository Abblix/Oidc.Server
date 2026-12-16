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
using System.Text;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ClientAuthentication;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Microsoft.Extensions.Time.Testing;
using Moq;
using Xunit;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Utils;
using Abblix.Oidc.Server.Common;

namespace Abblix.Oidc.Server.UnitTests.Features.ClientAuthentication;

public abstract class ClientAuthenticatorTestsBase<TAuthenticator>
    where TAuthenticator : IClientAuthenticator
{
    protected const string ClientId = "test_client_456";
    protected const string ClientSecret = "test_secret_abc123";

    protected abstract string ExpectedAuthenticationMethod { get; }

    protected abstract TAuthenticator CreateAuthenticator(
        Mock<IClientInfoProvider> clientInfoProvider,
        TimeProvider? timeProvider = null);

    protected abstract ClientRequest PrepareValidRequest(string clientId, string clientSecret);

    protected abstract ClientRequest PrepareMissingPrimaryCredentialRequest();

    protected abstract ClientRequest PrepareWrongFormatRequest();

    protected abstract ClientRequest PrepareEmptyClientIdRequest();

    protected abstract ClientRequest PrepareEmptyClientSecretRequest();

    protected abstract ClientRequest PrepareWhitespaceClientIdRequest();

    [Fact]
    public async Task ValidAuthentication_ShouldAuthenticate()
    {
        var clientInfoProvider = new Mock<IClientInfoProvider>(MockBehavior.Strict);
        var authenticator = CreateAuthenticator(clientInfoProvider);

        var clientInfo = CreateClientInfo(ClientSecret);
        clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, ClientId))
            .ReturnsAsync(clientInfo);

        var request = PrepareValidRequest(ClientId, ClientSecret);

        var result = await authenticator.TryAuthenticateClientAsync(SingleIssuer.Tenant, request, clientInfoProvider.Object);

        Assert.True(result.TryGetSuccess(out _));
        Assert.Equal(ClientId, result.GetSuccess().ClientId);
    }

    [Fact]
    public async Task AClientRegisteredOnlyAtAnotherTenant_IsRefused()
    {
        var acme = new TenantDefinition { Id = "acme", Issuer = new Uri("https://auth.example.com/acme") };
        var globex = new TenantDefinition { Id = "globex", Issuer = new Uri("https://auth.example.com/globex") };
        var clientInfoProvider = new Mock<IClientInfoProvider>(MockBehavior.Strict);
        clientInfoProvider
            .Setup(p => p.FindClientAsync(It.IsAny<TenantDefinition>(), ClientId))
            .ReturnsAsync((TenantDefinition tenant, string _) => tenant.Id == globex.Id ? CreateClientInfo(ClientSecret) : ClientAbsence.Unknown);
        var authenticator = CreateAuthenticator(clientInfoProvider);
        var request = PrepareValidRequest(ClientId, ClientSecret);

        Assert.False((await authenticator.TryAuthenticateClientAsync(acme, request, clientInfoProvider.Object)).TryGetSuccess(out _));
        Assert.True((await authenticator.TryAuthenticateClientAsync(globex, request, clientInfoProvider.Object)).TryGetSuccess(out _));
    }

    [Fact]
    public async Task MissingPrimaryCredential_ShouldReturnNull()
    {
        var clientInfoProvider = new Mock<IClientInfoProvider>(MockBehavior.Strict);
        var authenticator = CreateAuthenticator(clientInfoProvider);
        var request = PrepareMissingPrimaryCredentialRequest();

        var result = await authenticator.TryAuthenticateClientAsync(SingleIssuer.Tenant, request, clientInfoProvider.Object);

        Assert.False(result.TryGetSuccess(out _));
    }

    [Fact]
    public async Task WrongCredentialFormat_ShouldReturnNull()
    {
        var clientInfoProvider = new Mock<IClientInfoProvider>(MockBehavior.Strict);
        var authenticator = CreateAuthenticator(clientInfoProvider);
        var request = PrepareWrongFormatRequest();

        var result = await authenticator.TryAuthenticateClientAsync(SingleIssuer.Tenant, request, clientInfoProvider.Object);

        Assert.False(result.TryGetSuccess(out _));
    }

    [Fact]
    public async Task WrongClientSecret_ShouldReturnNull()
    {
        var clientInfoProvider = new Mock<IClientInfoProvider>(MockBehavior.Strict);
        var authenticator = CreateAuthenticator(clientInfoProvider);

        const string wrongSecret = "wrong_secret_xyz";
        var clientInfo = CreateClientInfo(ClientSecret);

        clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, ClientId))
            .ReturnsAsync(clientInfo);

        var request = PrepareValidRequest(ClientId, wrongSecret);

        var result = await authenticator.TryAuthenticateClientAsync(SingleIssuer.Tenant, request, clientInfoProvider.Object);

        Assert.False(result.TryGetSuccess(out _));
    }

    [Fact]
    public async Task ClientNotFound_ShouldReturnNull()
    {
        var clientInfoProvider = new Mock<IClientInfoProvider>(MockBehavior.Strict);
        var authenticator = CreateAuthenticator(clientInfoProvider);

        clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, ClientId))
            .ReturnsAsync(ClientAbsence.Unknown);

        var request = PrepareValidRequest(ClientId, ClientSecret);

        var result = await authenticator.TryAuthenticateClientAsync(SingleIssuer.Tenant, request, clientInfoProvider.Object);

        Assert.False(result.TryGetSuccess(out _));
    }

    [Fact]
    public async Task WrongAuthenticationMethod_ShouldReturnNull()
    {
        var clientInfoProvider = new Mock<IClientInfoProvider>(MockBehavior.Strict);
        var authenticator = CreateAuthenticator(clientInfoProvider);

        var clientInfo = CreateClientInfo(ClientSecret);
        clientInfo.TokenEndpointAuthMethod = GetWrongAuthenticationMethod();

        clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, ClientId))
            .ReturnsAsync(clientInfo);

        var request = PrepareValidRequest(ClientId, ClientSecret);

        var result = await authenticator.TryAuthenticateClientAsync(SingleIssuer.Tenant, request, clientInfoProvider.Object);

        Assert.False(result.TryGetSuccess(out _));
    }

    [Fact]
    public async Task NoClientSecretsConfigured_ShouldReturnNull()
    {
        var clientInfoProvider = new Mock<IClientInfoProvider>(MockBehavior.Strict);
        var authenticator = CreateAuthenticator(clientInfoProvider);

        var clientInfo = new ClientInfo(ClientId)
        {
            TokenEndpointAuthMethod = ExpectedAuthenticationMethod,
            ClientSecrets = []
        };

        clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, ClientId))
            .ReturnsAsync(clientInfo);

        var request = PrepareValidRequest(ClientId, ClientSecret);

        var result = await authenticator.TryAuthenticateClientAsync(SingleIssuer.Tenant, request, clientInfoProvider.Object);

        Assert.False(result.TryGetSuccess(out _));
    }

    [Fact]
    public async Task ExpiredClientSecret_ShouldReturnNull()
    {
        var timeProvider = new FakeTimeProvider();
        var now = timeProvider.GetUtcNow();

        var clientInfoProvider = new Mock<IClientInfoProvider>(MockBehavior.Strict);
        var authenticator = CreateAuthenticator(clientInfoProvider, timeProvider);

        var clientInfo = new ClientInfo(ClientId)
        {
            TokenEndpointAuthMethod = ExpectedAuthenticationMethod,
            ClientSecrets =
            [
                new ClientSecret
                {
                    Sha512Hash = SHA512.HashData(Encoding.UTF8.GetBytes(ClientSecret)),
                    ExpiresAt = now.AddDays(-1)
                }
            ]
        };

        clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, ClientId))
            .ReturnsAsync(clientInfo);

        var request = PrepareValidRequest(ClientId, ClientSecret);

        var result = await authenticator.TryAuthenticateClientAsync(SingleIssuer.Tenant, request, clientInfoProvider.Object);

        Assert.False(result.TryGetSuccess(out _));
    }

    [Fact]
    public async Task SpecialCharactersInCredentials_ShouldAuthenticate()
    {
        var clientInfoProvider = new Mock<IClientInfoProvider>(MockBehavior.Strict);
        var authenticator = CreateAuthenticator(clientInfoProvider);

        const string specialClientId = "client-with-dash@example.com";
        const string specialSecret = "p@ss:word!#$%^&*()";

        var clientInfo = CreateClientInfo(specialSecret, specialClientId);
        clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, specialClientId))
            .ReturnsAsync(clientInfo);

        var request = PrepareValidRequest(specialClientId, specialSecret);

        var result = await authenticator.TryAuthenticateClientAsync(SingleIssuer.Tenant, request, clientInfoProvider.Object);

        Assert.True(result.TryGetSuccess(out _));
        Assert.Equal(specialClientId, result.GetSuccess().ClientId);
    }

    [Fact]
    public async Task MultipleSecrets_OneValid_ShouldAuthenticate()
    {
        var timeProvider = new FakeTimeProvider();
        var now = timeProvider.GetUtcNow();

        var clientInfoProvider = new Mock<IClientInfoProvider>(MockBehavior.Strict);
        var authenticator = CreateAuthenticator(clientInfoProvider, timeProvider);

        var clientInfo = new ClientInfo(ClientId)
        {
            TokenEndpointAuthMethod = ExpectedAuthenticationMethod,
            ClientSecrets =
            [
                new ClientSecret
                {
                    Sha512Hash = SHA512.HashData(Encoding.UTF8.GetBytes("old_secret")),
                    ExpiresAt = now.AddDays(-1)
                },
                new ClientSecret
                {
                    Sha512Hash = SHA512.HashData(Encoding.UTF8.GetBytes(ClientSecret)),
                    ExpiresAt = now.AddDays(30)
                }
            ]
        };

        clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, ClientId))
            .ReturnsAsync(clientInfo);

        var request = PrepareValidRequest(ClientId, ClientSecret);

        var result = await authenticator.TryAuthenticateClientAsync(SingleIssuer.Tenant, request, clientInfoProvider.Object);

        Assert.True(result.TryGetSuccess(out _));
        Assert.Equal(ClientId, result.GetSuccess().ClientId);
    }

    [Fact]
    public async Task EmptyClientId_ShouldReturnNull()
    {
        var clientInfoProvider = new Mock<IClientInfoProvider>(MockBehavior.Strict);
        var authenticator = CreateAuthenticator(clientInfoProvider);
        var request = PrepareEmptyClientIdRequest();

        var result = await authenticator.TryAuthenticateClientAsync(SingleIssuer.Tenant, request, clientInfoProvider.Object);

        Assert.False(result.TryGetSuccess(out _));
    }

    [Fact]
    public async Task EmptyClientSecret_ShouldReturnNull()
    {
        var clientInfoProvider = new Mock<IClientInfoProvider>(MockBehavior.Strict);
        var authenticator = CreateAuthenticator(clientInfoProvider);

        var clientInfo = CreateClientInfo(ClientSecret);
        clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, ClientId))
            .ReturnsAsync(clientInfo);

        var request = PrepareEmptyClientSecretRequest();

        var result = await authenticator.TryAuthenticateClientAsync(SingleIssuer.Tenant, request, clientInfoProvider.Object);

        Assert.False(result.TryGetSuccess(out _));
    }

    [Fact]
    public async Task WhitespaceClientId_ShouldReturnNull()
    {
        var clientInfoProvider = new Mock<IClientInfoProvider>(MockBehavior.Strict);
        var authenticator = CreateAuthenticator(clientInfoProvider);
        var request = PrepareWhitespaceClientIdRequest();

        var result = await authenticator.TryAuthenticateClientAsync(SingleIssuer.Tenant, request, clientInfoProvider.Object);

        Assert.False(result.TryGetSuccess(out _));
    }

    [Fact]
    public void ClientAuthenticationMethodsSupported_ShouldReturnExpectedMethod()
    {
        var clientInfoProvider = new Mock<IClientInfoProvider>(MockBehavior.Strict);
        var authenticator = CreateAuthenticator(clientInfoProvider);

        var methods = authenticator.ClientAuthenticationMethodsSupported.ToArray();

        Assert.Single(methods);
        Assert.Equal(ExpectedAuthenticationMethod, methods[0]);
    }

    protected ClientInfo CreateClientInfo(string secret, string? clientId = null)
    {
        return new ClientInfo(clientId ?? ClientId)
        {
            TokenEndpointAuthMethod = ExpectedAuthenticationMethod,
            ClientSecrets =
            [
                new ClientSecret
                {
                    Sha512Hash = TestSecretHasher.HashSecret(secret)
                }
            ]
        };
    }

    private string GetWrongAuthenticationMethod()
    {
        return ExpectedAuthenticationMethod switch
        {
            ClientAuthenticationMethods.ClientSecretBasic => ClientAuthenticationMethods.ClientSecretPost,
            ClientAuthenticationMethods.ClientSecretPost => ClientAuthenticationMethods.ClientSecretBasic,
            ClientAuthenticationMethods.ClientSecretJwt => ClientAuthenticationMethods.ClientSecretBasic,
            _ => ClientAuthenticationMethods.None
        };
    }

    [Fact]
    public async Task ARequestWithOnlyAClientId_PresentsNoCredential()
    {
        var clientInfoProvider = new Mock<IClientInfoProvider>(MockBehavior.Strict);
        var authenticator = CreateAuthenticator(clientInfoProvider);

        var result = await authenticator.TryAuthenticateClientAsync(SingleIssuer.Tenant, new ClientRequest { ClientId = ClientId }, clientInfoProvider.Object);

        Assert.True(result.TryGetFailure(out var failure));
        Assert.IsType<UnauthenticatedCallerError>(failure);
    }
}
