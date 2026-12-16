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
using Abblix.Oidc.Server.Endpoints.Token.Grants;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.RandomGenerators;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Model;
using Microsoft.Extensions.Time.Testing;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Token;

public class ClientCredentialsGrantHandlerTests
{
    private const string ClientId = "service_client_123";

    [Fact]
    public async Task ValidRequest_WithScopes_ShouldReturnGrant()
    {
        var sessionIdGenerator = new Mock<ISessionIdGenerator>(MockBehavior.Strict);
        sessionIdGenerator.Setup(g => g.GenerateSessionId()).Returns("session_123");
        var handler = new ClientCredentialsGrantHandler(sessionIdGenerator.Object, TimeProvider.System);
        var clientInfo = new ClientInfo(ClientId);
        var requestedScopes = new[] { "api.read", "api.write" };
        var tokenRequest = new TokenRequest
        {
            Scope = requestedScopes
        };

        var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.NotNull(grant);
        Assert.Equal(ClientId, grant.Context.ClientId);
        Assert.Equal(requestedScopes, grant.Context.Scope);
        Assert.Equal(ClientId, grant.AuthSession.Subject);
        Assert.Equal(GrantTypes.ClientCredentials, grant.AuthSession.IdentityProvider);
        Assert.NotNull(grant.AuthSession.SessionId);
    }

    [Fact]
    public async Task ValidRequest_WithoutScopes_ShouldReturnGrant()
    {
        var sessionIdGenerator = new Mock<ISessionIdGenerator>(MockBehavior.Strict);
        sessionIdGenerator.Setup(g => g.GenerateSessionId()).Returns("session_123");
        var handler = new ClientCredentialsGrantHandler(sessionIdGenerator.Object, TimeProvider.System);
        var clientInfo = new ClientInfo(ClientId);
        var tokenRequest = new TokenRequest { Scope = null! };

        var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.NotNull(grant);
        Assert.Equal(ClientId, grant.Context.ClientId);
        Assert.Null(grant.Context.Scope);
    }

    [Fact]
    public async Task ValidRequest_WithEmptyScopes_ShouldReturnGrant()
    {
        var sessionIdGenerator = new Mock<ISessionIdGenerator>(MockBehavior.Strict);
        sessionIdGenerator.Setup(g => g.GenerateSessionId()).Returns("session_123");
        var handler = new ClientCredentialsGrantHandler(sessionIdGenerator.Object, TimeProvider.System);
        var clientInfo = new ClientInfo(ClientId);
        var tokenRequest = new TokenRequest
        {
            Scope = []
        };

        var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.NotNull(grant);
        Assert.Equal(ClientId, grant.Context.ClientId);
        Assert.Empty(grant.Context.Scope);
    }

    [Fact]
    public async Task AuthSession_ShouldUseClientIdAsSubject()
    {
        var sessionIdGenerator = new Mock<ISessionIdGenerator>(MockBehavior.Strict);
        sessionIdGenerator.Setup(g => g.GenerateSessionId()).Returns("session_123");
        var handler = new ClientCredentialsGrantHandler(sessionIdGenerator.Object, TimeProvider.System);
        var clientInfo = new ClientInfo(ClientId);
        var tokenRequest = new TokenRequest();

        var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.Equal(ClientId, grant.AuthSession.Subject);
    }

    [Fact]
    public async Task MultipleRequests_ShouldGenerateUniqueSessionIds()
    {
        var callCount = 0;
        var sessionIdGenerator = new Mock<ISessionIdGenerator>(MockBehavior.Strict);
        sessionIdGenerator.Setup(g => g.GenerateSessionId()).Returns(() => $"session_{++callCount}");
        var handler = new ClientCredentialsGrantHandler(sessionIdGenerator.Object, TimeProvider.System);
        var clientInfo = new ClientInfo(ClientId);
        var tokenRequest = new TokenRequest();

        var result1 = await handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);
        var result2 = await handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result1.TryGetSuccess(out var grant1));
        Assert.True(result2.TryGetSuccess(out var grant2));
        Assert.Equal("session_1", grant1.AuthSession.SessionId);
        Assert.Equal("session_2", grant2.AuthSession.SessionId);
        Assert.NotEqual(grant1.AuthSession.SessionId, grant2.AuthSession.SessionId);
    }

    [Fact]
    public async Task AuthSession_ShouldUseProvidedAuthenticationTime()
    {
        var sessionIdGenerator = new Mock<ISessionIdGenerator>(MockBehavior.Strict);
        sessionIdGenerator.Setup(g => g.GenerateSessionId()).Returns("session_123");
        var fixedTime = new DateTimeOffset(2024, 11, 6, 12, 0, 0, TimeSpan.Zero);
        var timeProvider = new FakeTimeProvider(fixedTime);
        var handler = new ClientCredentialsGrantHandler(sessionIdGenerator.Object, timeProvider);
        var clientInfo = new ClientInfo(ClientId);
        var tokenRequest = new TokenRequest();

        var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.Equal(fixedTime, grant.AuthSession.AuthenticationTime);
    }

    [Fact]
    public async Task AuthSession_ShouldSetIdentityProviderToClientCredentials()
    {
        var sessionIdGenerator = new Mock<ISessionIdGenerator>(MockBehavior.Strict);
        sessionIdGenerator.Setup(g => g.GenerateSessionId()).Returns("session_123");
        var handler = new ClientCredentialsGrantHandler(sessionIdGenerator.Object, TimeProvider.System);
        var clientInfo = new ClientInfo(ClientId);
        var tokenRequest = new TokenRequest();

        var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.Equal(GrantTypes.ClientCredentials, grant.AuthSession.IdentityProvider);
        // The mark UserInfo and introspection read is the one this grant writes
        Assert.True(ClientCredentialsSession.IsClientItself(grant.AuthSession.IdentityProvider));
    }

    [Fact]
    public void GrantTypesSupported_ShouldReturnClientCredentials()
    {
        var sessionIdGenerator = new Mock<ISessionIdGenerator>();
        var handler = new ClientCredentialsGrantHandler(sessionIdGenerator.Object, TimeProvider.System);

        var grantTypes = handler.GrantTypesSupported.ToArray();

        Assert.Single(grantTypes);
        Assert.Equal(GrantTypes.ClientCredentials, grantTypes[0]);
    }

    [Fact]
    public async Task Request_WithMultipleScopes_ShouldIncludeAllScopes()
    {
        var sessionIdGenerator = new Mock<ISessionIdGenerator>(MockBehavior.Strict);
        sessionIdGenerator.Setup(g => g.GenerateSessionId()).Returns("session_123");
        var handler = new ClientCredentialsGrantHandler(sessionIdGenerator.Object, TimeProvider.System);
        var clientInfo = new ClientInfo(ClientId);
        var requestedScopes = new[] { "api.read", "api.write", "api.delete", "admin" };
        var tokenRequest = new TokenRequest
        {
            Scope = requestedScopes
        };

        var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.Equal(requestedScopes, grant.Context.Scope);
    }

    [Fact]
    public async Task DifferentClients_ShouldReturnDistinctGrants()
    {
        var sessionIdGenerator = new Mock<ISessionIdGenerator>(MockBehavior.Strict);
        sessionIdGenerator.Setup(g => g.GenerateSessionId()).Returns("session_123");
        var handler = new ClientCredentialsGrantHandler(sessionIdGenerator.Object, TimeProvider.System);
        var clientInfo1 = new ClientInfo("client1");
        var clientInfo2 = new ClientInfo("client2");
        var tokenRequest = new TokenRequest { Scope = ["api.read"] };

        var result1 = await handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo1, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);
        var result2 = await handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo2, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result1.TryGetSuccess(out var grant1));
        Assert.True(result2.TryGetSuccess(out var grant2));
        Assert.Equal("client1", grant1.Context.ClientId);
        Assert.Equal("client2", grant2.Context.ClientId);
        Assert.Equal("client1", grant1.AuthSession.Subject);
        Assert.Equal("client2", grant2.AuthSession.Subject);
    }

    // RFC 8707: in this direct grant the token request is the authorization, so a requested resource is the
    // audience.
    [Fact]
    public async Task Request_WithResources_ShouldSeedResourcesOntoContext()
    {
        var sessionIdGenerator = new Mock<ISessionIdGenerator>(MockBehavior.Strict);
        sessionIdGenerator.Setup(g => g.GenerateSessionId()).Returns("session_123");
        var handler = new ClientCredentialsGrantHandler(sessionIdGenerator.Object, TimeProvider.System);
        var clientInfo = new ClientInfo(ClientId);
        var resources = new[] { new Uri("https://api.example.com/orders") };
        var tokenRequest = new TokenRequest
        {
            Scope = ["api.read"],
            Resources = resources,
        };

        var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.Equal(resources, grant.Context.Resources);
    }

    // Null rather than an empty array, so the audience falls back to the client id downstream.
    [Fact]
    public async Task Request_WithoutResources_ShouldLeaveContextResourcesNull()
    {
        var sessionIdGenerator = new Mock<ISessionIdGenerator>(MockBehavior.Strict);
        sessionIdGenerator.Setup(g => g.GenerateSessionId()).Returns("session_123");
        var handler = new ClientCredentialsGrantHandler(sessionIdGenerator.Object, TimeProvider.System);
        var clientInfo = new ClientInfo(ClientId);
        var tokenRequest = new TokenRequest { Scope = ["api.read"] };

        var result = await handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.Null(grant.Context.Resources);
    }
}
