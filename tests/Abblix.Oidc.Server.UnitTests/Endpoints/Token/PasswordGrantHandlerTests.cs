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
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Endpoints.Token.Grants;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Model;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Token;

public class PasswordGrantHandlerTests
{
    private const string ClientId = "test_client_123";
    private const string UserName = "testuser";
    private const string Password = "testpassword123";

    private readonly Mock<IUserCredentialsAuthenticator> _credentialsAuthenticator;
    private readonly PasswordGrantHandler _handler;

    public PasswordGrantHandlerTests()
    {
        _credentialsAuthenticator = new Mock<IUserCredentialsAuthenticator>(MockBehavior.Strict);

        _handler = new PasswordGrantHandler(
            _credentialsAuthenticator.Object);
    }

    // RFC 6749 section 5.2: a token request without the required username or password is invalid_request.
    [Theory]
    [InlineData(null, Password)]
    [InlineData(UserName, null)]
    public async Task AuthorizeAsync_MissingCredentialParameter_ReturnsInvalidRequest(
        string? userName, string? password)
    {
        var tokenRequest = new TokenRequest { UserName = userName, Password = password };

        var result = await _handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, new ClientInfo(ClientId), Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidRequest, error.Error);
    }

    [Fact]
    public async Task ValidCredentials_ShouldReturnGrant()
    {
        var clientInfo = new ClientInfo(ClientId);
        var tokenRequest = new TokenRequest
        {
            UserName = UserName,
            Password = Password,
            Scope = [Scopes.OpenId]
        };

        var expectedGrant = new AuthorizedGrant(
            new AuthSession("user123", "session1", TimeProvider.System.GetUtcNow(), "192.168.1.1"),
            Context: new AuthorizationContext(ClientId, tokenRequest.Scope, null));

        _credentialsAuthenticator
            .Setup(a => a.ValidateAsync(TestTenant.Matched, UserName, Password, It.Is<AuthorizationContext>(ctx =>
                ctx.ClientId == ClientId &&
                ctx.Scope.SequenceEqual(tokenRequest.Scope))))
            .ReturnsAsync(expectedGrant);

        var result = await _handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.NotNull(grant);
        Assert.Equal(ClientId, grant.Context.ClientId);
    }

    [Fact]
    public async Task InvalidCredentials_ShouldReturnError()
    {
        var clientInfo = new ClientInfo(ClientId);
        var tokenRequest = new TokenRequest
        {
            UserName = UserName,
            Password = "wrongpassword",
            Scope = [Scopes.OpenId]
        };

        var authError = new OidcError(ErrorCodes.InvalidGrant, "Invalid username or password");
        _credentialsAuthenticator
            .Setup(a => a.ValidateAsync(TestTenant.Matched, UserName, "wrongpassword", It.IsAny<AuthorizationContext>()))
            .ReturnsAsync(authError);

        var result = await _handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidGrant, error.Error);
        Assert.Contains("Invalid username or password", error.ErrorDescription);
    }

    [Fact]
    public async Task LockedAccount_ShouldReturnError()
    {
        var clientInfo = new ClientInfo(ClientId);
        var tokenRequest = new TokenRequest
        {
            UserName = UserName,
            Password = Password,
            Scope = [Scopes.OpenId]
        };

        var authError = new OidcError(ErrorCodes.InvalidGrant, "Account is locked");
        _credentialsAuthenticator
            .Setup(a => a.ValidateAsync(TestTenant.Matched, UserName, Password, It.IsAny<AuthorizationContext>()))
            .ReturnsAsync(authError);

        var result = await _handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidGrant, error.Error);
        Assert.Contains("Account is locked", error.ErrorDescription);
    }

    [Fact]
    public async Task SpecialCharactersInCredentials_ShouldProcess()
    {
        var specialUserName = "user@example.com";
        var specialPassword = "p@ss:w0rd!#$%^&*()";
        var clientInfo = new ClientInfo(ClientId);
        var tokenRequest = new TokenRequest
        {
            UserName = specialUserName,
            Password = specialPassword,
            Scope = [Scopes.OpenId]
        };

        var expectedGrant = new AuthorizedGrant(
            new AuthSession("user123", "session1", TimeProvider.System.GetUtcNow(), "192.168.1.1"),
            Context: new AuthorizationContext(ClientId, tokenRequest.Scope, null));

        _credentialsAuthenticator
            .Setup(a => a.ValidateAsync(TestTenant.Matched, specialUserName, specialPassword, It.IsAny<AuthorizationContext>()))
            .ReturnsAsync(expectedGrant);

        var result = await _handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.NotNull(grant);
    }

    [Fact]
    public async Task MultipleScopes_ShouldPassToAuthenticator()
    {
        var clientInfo = new ClientInfo(ClientId);
        var scopes = new[] { Scopes.OpenId, Scopes.Profile, Scopes.Email };
        var tokenRequest = new TokenRequest
        {
            UserName = UserName,
            Password = Password,
            Scope = scopes
        };

        var expectedGrant = new AuthorizedGrant(
            new AuthSession("user123", "session1", TimeProvider.System.GetUtcNow(), "192.168.1.1"),
            Context: new AuthorizationContext(ClientId, scopes, null));

        _credentialsAuthenticator
            .Setup(a => a.ValidateAsync(TestTenant.Matched, UserName, Password, It.Is<AuthorizationContext>(ctx =>
                ctx.Scope.SequenceEqual(scopes))))
            .ReturnsAsync(expectedGrant);

        var result = await _handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.NotNull(grant);
    }

    [Fact]
    public async Task NoScopes_ShouldPassNullToAuthenticator()
    {
        var clientInfo = new ClientInfo(ClientId);
        var tokenRequest = new TokenRequest
        {
            UserName = UserName,
            Password = Password,
            Scope = null!
        };

        var expectedGrant = new AuthorizedGrant(
            new AuthSession("user123", "session1", TimeProvider.System.GetUtcNow(), "192.168.1.1"),
            Context: new AuthorizationContext(ClientId, null!, null));

        _credentialsAuthenticator
            .Setup(a => a.ValidateAsync(TestTenant.Matched, UserName, Password, It.Is<AuthorizationContext>(ctx =>
                ctx.Scope == null)))
            .ReturnsAsync(expectedGrant);

        var result = await _handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.True(result.TryGetSuccess(out var grant));
        Assert.NotNull(grant);
    }

    [Fact]
    public void GrantTypesSupported_ShouldReturnPassword()
    {
        var grantTypes = _handler.GrantTypesSupported.ToArray();

        Assert.Single(grantTypes);
        Assert.Equal(GrantTypes.Password, grantTypes[0]);
    }

    [Fact]
    public async Task AuthorizationContext_ShouldContainClientId()
    {
        var clientInfo = new ClientInfo(ClientId);
        var tokenRequest = new TokenRequest
        {
            UserName = UserName,
            Password = Password,
            Scope = [Scopes.OpenId]
        };

        var expectedGrant = new AuthorizedGrant(
            new AuthSession("user123", "session1", TimeProvider.System.GetUtcNow(), "192.168.1.1"),
            Context: new AuthorizationContext(ClientId, tokenRequest.Scope, null));

        AuthorizationContext? capturedContext = null;
        _credentialsAuthenticator
            .Setup(a => a.ValidateAsync(TestTenant.Matched, UserName, Password, It.IsAny<AuthorizationContext>()))
            .ReturnsAsync(expectedGrant)
            .Callback<TenantDefinition, string, string, AuthorizationContext>((_, _, _, ctx) => capturedContext = ctx);

        await _handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.NotNull(capturedContext);
        Assert.Equal(ClientId, capturedContext.ClientId);
        Assert.Equal(tokenRequest.Scope, capturedContext.Scope);
    }

    // RFC 8707: in this direct grant the token request is the authorization, so a requested resource is the
    // audience.
    [Fact]
    public async Task Request_WithResources_ShouldSeedResourcesOntoContext()
    {
        var clientInfo = new ClientInfo(ClientId);
        var resources = new[] { new Uri("https://api.example.com/orders") };
        var tokenRequest = new TokenRequest
        {
            UserName = UserName,
            Password = Password,
            Scope = [Scopes.OpenId],
            Resources = resources,
        };

        var fixedTime = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
        var expectedGrant = new AuthorizedGrant(
            new AuthSession("user123", "session1", fixedTime, "192.168.1.1"),
            Context: new AuthorizationContext(ClientId, tokenRequest.Scope, null));

        AuthorizationContext? capturedContext = null;
        _credentialsAuthenticator
            .Setup(a => a.ValidateAsync(TestTenant.Matched, UserName, Password, It.IsAny<AuthorizationContext>()))
            .ReturnsAsync(expectedGrant)
            .Callback<TenantDefinition, string, string, AuthorizationContext>((_, _, _, ctx) => capturedContext = ctx);

        await _handler.AuthorizeAsync(SingleIssuer.Tenant, tokenRequest, clientInfo, Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        Assert.NotNull(capturedContext);
        Assert.Equal(resources, capturedContext.Resources);
    }
}
