// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.Tokens.Validation;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Token.Validation;
using Abblix.Oidc.Server.Features.ClientAuthentication;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Moq;
using Xunit;
using Abblix.Utils;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Features.RateLimiting;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Token.Validation;

public class ClientValidatorTests
{
    private static readonly IClientInfoProvider Clients = new Mock<IClientInfoProvider>().Object;

    private readonly Mock<IClientAuthenticator> _clientAuthenticator;
    private readonly Mock<IAuthServiceJwtReader> _jwtReader;
    private readonly ClientValidator _validator;

    public ClientValidatorTests()
    {
        _clientAuthenticator = new Mock<IClientAuthenticator>(MockBehavior.Strict);
        _clientAuthenticator
            .Setup(a => a.FindPresentedCredentialsAsync(
                It.IsAny<TenantDefinition>(), It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .ReturnsAsync([]);
        _jwtReader = new Mock<IAuthServiceJwtReader>(MockBehavior.Strict);
        _validator = new ClientValidator(_clientAuthenticator.Object, Clients, _jwtReader.Object);
    }

    private const string RefreshToken = "refresh-token";
    private const string PublicClientId = "public-client";

    private static TokenValidationContext RefreshContext(string grantType = GrantTypes.RefreshToken, string? clientId = null)
        => new(
            new TokenRequest { GrantType = grantType, RefreshToken = RefreshToken },
            new ClientRequest { ClientId = clientId });

    private void ArrangeRefreshTokenOf(string? clientId)
    {
        var token = new JsonWebToken();
        token.Header.Type = JwtTypes.RefreshToken;
        token.Payload.ClientId = clientId;

        // Read for the client it names whatever its lifetime, so an expired one reaches the grant, which answers it
        // invalid_grant
        _jwtReader
            .Setup(r => r.ReadAuthenticAsync(
                It.IsAny<TenantDefinition>(),
                null,
                It.IsAny<IClientInfoProvider>(),
                RefreshToken,
                It.IsAny<TokenTypePolicy>(),
                It.Is<ValidationOptions>(options => (options & ValidationOptions.ValidateLifetime) == 0)))
            .ReturnsAsync(token);
    }

    // OAuth 2.1 (draft-ietf-oauth-v2-1-17) sections 3.2.2 and 4.3.1: a refresh with no credential and no client_id is
    // authenticated once, as the client its token names: an attempt without it would be charged to the source as failed
    [Fact]
    public async Task ARefreshTokenRequestWithoutClientId_IsAuthenticatedAsTheClientItsTokenNames()
    {
        var context = RefreshContext();
        ArrangeRefreshTokenOf(PublicClientId);
        var publicClient = new ClientInfo(PublicClientId);
        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(
                TestTenant.Matched, It.Is<ClientRequest>(r => r.ClientId == null), It.IsAny<IClientInfoProvider>()))
            .ReturnsAsync(ClientAuthenticationFailures.NoCredential);
        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(
                TestTenant.Matched, It.Is<ClientRequest>(r => r.ClientId == PublicClientId), It.IsAny<IClientInfoProvider>()))
            .ReturnsAsync(publicClient);

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context, TestContext.Current.CancellationToken);

        Assert.Null(error);
        Assert.Same(publicClient, context.ClientInfo);
        _clientAuthenticator.Verify(
            a => a.TryAuthenticateClientAsync(
                It.IsAny<TenantDefinition>(), It.Is<ClientRequest>(r => r.ClientId == null), It.IsAny<IClientInfoProvider>()),
            Times.Never);
    }

    // OAuth 2.1 section 3.2.4 owes a Basic challenge to a request that used HTTP Basic, so a refresh that sent no
    // Authorization header owes none, whatever method the client its token names is registered for
    [Fact]
    public async Task ARefusalOfTheClientTheTokenNames_OwesNoChallengeWithoutTheHeader()
    {
        var context = RefreshContext();
        ArrangeRefreshTokenOf(PublicClientId);
        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .ReturnsAsync(ClientAuthenticationFailures.NoCredential);

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context, TestContext.Current.CancellationToken);

        Assert.Equal(ErrorCodes.InvalidClient, error?.Error);
        Assert.False(error?.BasicChallengeOwed);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ARefreshTokenNamingNoClient_LeavesTheRequestUnauthenticated(bool readable)
    {
        var context = RefreshContext();
        if (readable)
        {
            ArrangeRefreshTokenOf(null);
        }
        else
        {
            _jwtReader
                .Setup(r => r.ReadAuthenticAsync(
                    It.IsAny<TenantDefinition>(), null, It.IsAny<IClientInfoProvider>(), RefreshToken, It.IsAny<TokenTypePolicy>(),
                    It.IsAny<ValidationOptions>()))
                .ReturnsAsync(new JwtValidationError(JwtError.InvalidToken, "unreadable"));
        }

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .ReturnsAsync(ClientAuthenticationFailures.NoCredential);

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context, TestContext.Current.CancellationToken);

        Assert.Equal(ErrorCodes.InvalidClient, error?.Error);
        _clientAuthenticator.Verify(
            a => a.TryAuthenticateClientAsync(It.IsAny<TenantDefinition>(), It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()),
            Times.Once);
    }

    [Theory]
    [InlineData(GrantTypes.RefreshToken, PublicClientId, false)]
    [InlineData(GrantTypes.RefreshToken, null, true)]
    [InlineData(GrantTypes.AuthorizationCode, null, false)]
    public async Task ARequestOtherThanARefreshWithoutAnyCredential_DoesNotHaveItsRefreshTokenRead(
        string grantType, string? clientId, bool credentialFails)
    {
        var context = RefreshContext(grantType, clientId);
        if (credentialFails)
        {
            _clientAuthenticator
                .Setup(a => a.FindPresentedCredentialsAsync(
                    It.IsAny<TenantDefinition>(), It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
                .ReturnsAsync([nameof(ClientRequest.ClientSecret)]);
        }

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .ReturnsAsync(credentialFails ? ClientAuthenticationFailures.InvalidCredential : ClientAuthenticationFailures.NoCredential);

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context, TestContext.Current.CancellationToken);

        Assert.Equal(ErrorCodes.InvalidClient, error?.Error);
        _jwtReader.VerifyNoOtherCalls();
    }

    // RFC 8705 section 2 has an mTLS client "include the client_id parameter": without it a certificate counts as no
    // credential, yet does not authenticate the tls_client_auth client the refresh token names
    [Fact]
    public async Task ARefreshWithAClientCertificateWithoutClientId_IsNotAuthenticatedAsTheClientItsTokenNames()
    {
        const string mutualTlsClientId = "mtls-client";
        using var key = RSA.Create(2048);
        using var certificate = new CertificateRequest(
                $"CN={mutualTlsClientId}", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            .CreateSelfSigned(
                new DateTimeOffset(2025, 1, 1, 0, 0, 0, TimeSpan.Zero),
                new DateTimeOffset(2027, 1, 1, 0, 0, 0, TimeSpan.Zero));
        var context = new TokenValidationContext(
            new TokenRequest { GrantType = GrantTypes.RefreshToken, RefreshToken = RefreshToken },
            new ClientRequest { ClientCertificate = certificate });
        ArrangeRefreshTokenOf(mutualTlsClientId);
        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(
                TestTenant.Matched, It.Is<ClientRequest>(r => r.ClientId == mutualTlsClientId), It.IsAny<IClientInfoProvider>()))
            .ReturnsAsync(new ClientInfo(mutualTlsClientId) { TokenEndpointAuthMethod = ClientAuthenticationMethods.TlsClientAuth });
        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(
                TestTenant.Matched, It.Is<ClientRequest>(r => r.ClientId == null), It.IsAny<IClientInfoProvider>()))
            .ReturnsAsync(ClientAuthenticationFailures.NoCredential);

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context, TestContext.Current.CancellationToken);

        Assert.Equal(ErrorCodes.InvalidClient, error?.Error);
        _jwtReader.Verify(
            r => r.ReadAuthenticAsync(
                It.IsAny<TenantDefinition>(), It.IsAny<ClientInfo?>(), It.IsAny<IClientInfoProvider>(), It.IsAny<string>(),
                It.IsAny<TokenTypePolicy>(), It.IsAny<ValidationOptions>()),
            Times.Never);
    }

    // The credentials are sought before the refresh token is read, so a source past its failure budget is refused
    // before a signature check is spent on it
    [Fact]
    public async Task ASourceRefusedWhenItsCredentialsAreSought_HasNoRefreshTokenRead()
    {
        var context = RefreshContext();
        _clientAuthenticator
            .Setup(a => a.FindPresentedCredentialsAsync(
                It.IsAny<TenantDefinition>(), It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .ThrowsAsync(new TooManyAuthenticationFailuresException(
                new TooManyRequestsError("Too many failed authentications", TimeSpan.FromMinutes(1), CallerRateLimiters.AuthenticationFailures)));

        await Assert.ThrowsAsync<TooManyAuthenticationFailuresException>(
            () => _validator.ValidateAsync(SingleIssuer.Tenant, context, TestContext.Current.CancellationToken));

        _jwtReader.VerifyNoOtherCalls();
    }

    private static TokenValidationContext CreateContext(ClientRequest? clientRequest = null)
    {
        var tokenRequest = new TokenRequest();
        return new TokenValidationContext(tokenRequest, clientRequest ?? new ClientRequest());
    }

    [Fact]
    public async Task ValidateAsync_WithSuccessfulAuthentication_ShouldSucceed()
    {
        var clientRequest = new ClientRequest { ClientId = TestConstants.DefaultClientId };
        var context = CreateContext(clientRequest);
        var clientInfo = new ClientInfo(TestConstants.DefaultClientId);

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .ReturnsAsync(clientInfo);

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context, TestContext.Current.CancellationToken);

        Assert.Null(error);
        Assert.Same(clientInfo, context.ClientInfo);
    }

    [Fact]
    public async Task ValidateAsync_WhenAuthenticationFails_ShouldReturnError()
    {
        var clientRequest = new ClientRequest { ClientId = "invalid_client" };
        var context = CreateContext(clientRequest);

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .ReturnsAsync(ClientAuthenticationFailures.InvalidCredential);

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context, TestContext.Current.CancellationToken);

        Assert.NotNull(error);
        Assert.Equal(ErrorCodes.InvalidClient, error.Error);
        Assert.Contains("not authorized", error.ErrorDescription);
    }

    [Fact]
    public async Task ValidateAsync_ShouldPassClientRequestToAuthenticator()
    {
        var clientRequest = new ClientRequest { ClientId = TestConstants.DefaultClientId, ClientSecret = TestConstants.DefaultClientSecret };
        var context = CreateContext(clientRequest);
        var clientInfo = new ClientInfo(TestConstants.DefaultClientId);

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, clientRequest, It.IsAny<IClientInfoProvider>()))
            .ReturnsAsync(clientInfo);

        await _validator.ValidateAsync(SingleIssuer.Tenant, context, TestContext.Current.CancellationToken);

        _clientAuthenticator.Verify(a => a.TryAuthenticateClientAsync(TestTenant.Matched, clientRequest, It.IsAny<IClientInfoProvider>()), Times.Once);
    }

    [Fact]
    public async Task ValidateAsync_OnSuccess_ShouldSetClientInfoInContext()
    {
        var context = CreateContext();
        var clientInfo = new ClientInfo(TestConstants.DefaultClientId) { ClientName = "Test Client" };

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .ReturnsAsync(clientInfo);

        await _validator.ValidateAsync(SingleIssuer.Tenant, context, TestContext.Current.CancellationToken);

        Assert.Same(clientInfo, context.ClientInfo);
        Assert.Equal(TestConstants.DefaultClientId, context.ClientInfo.ClientId);
        Assert.Equal("Test Client", context.ClientInfo.ClientName);
    }

    [Fact]
    public async Task ValidateAsync_ShouldCallAuthenticatorOnce()
    {
        var context = CreateContext();
        var clientInfo = new ClientInfo(TestConstants.DefaultClientId);

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .ReturnsAsync(clientInfo);

        await _validator.ValidateAsync(SingleIssuer.Tenant, context, TestContext.Current.CancellationToken);

        _clientAuthenticator.Verify(
            a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()),
            Times.Once);
    }

    [Fact]
    public async Task ValidateAsync_OnAuthenticationFailure_ShouldReturnProperError()
    {
        var context = CreateContext();

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .ReturnsAsync(ClientAuthenticationFailures.InvalidCredential);

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context, TestContext.Current.CancellationToken);

        Assert.NotNull(error);
        Assert.Equal(ErrorCodes.InvalidClient, error.Error);
        Assert.False(string.IsNullOrWhiteSpace(error.ErrorDescription));
    }

    [Fact]
    public async Task ValidateAsync_WithDifferentClientRequests_ShouldWork()
    {
        var clientRequest1 = new ClientRequest { ClientId = "client1" };
        var clientRequest2 = new ClientRequest { ClientId = "client2", ClientSecret = TestConstants.DefaultClientSecret };
        var context1 = CreateContext(clientRequest1);
        var context2 = CreateContext(clientRequest2);
        var clientInfo1 = new ClientInfo("client1");
        var clientInfo2 = new ClientInfo("client2");

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, clientRequest1, It.IsAny<IClientInfoProvider>()))
            .ReturnsAsync(clientInfo1);
        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, clientRequest2, It.IsAny<IClientInfoProvider>()))
            .ReturnsAsync(clientInfo2);

        var error1 = await _validator.ValidateAsync(SingleIssuer.Tenant, context1, TestContext.Current.CancellationToken);
        var error2 = await _validator.ValidateAsync(SingleIssuer.Tenant, context2, TestContext.Current.CancellationToken);

        Assert.Null(error1);
        Assert.Null(error2);
        Assert.Same(clientInfo1, context1.ClientInfo);
        Assert.Same(clientInfo2, context2.ClientInfo);
    }

    [Fact]
    public async Task ValidateAsync_OnFailure_ShouldNotModifyContext()
    {
        var context = CreateContext();

        _clientAuthenticator
            .Setup(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()))
            .ReturnsAsync(ClientAuthenticationFailures.InvalidCredential);

        await _validator.ValidateAsync(SingleIssuer.Tenant, context, TestContext.Current.CancellationToken);

        // ClientInfo is not read here: its getter throws while unset
        _clientAuthenticator.Verify(a => a.TryAuthenticateClientAsync(TestTenant.Matched, It.IsAny<ClientRequest>(), It.IsAny<IClientInfoProvider>()), Times.Once);
    }
}
