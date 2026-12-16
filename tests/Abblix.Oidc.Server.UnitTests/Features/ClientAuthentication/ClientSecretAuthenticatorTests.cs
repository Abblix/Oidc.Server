// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ClientAuthentication;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Hashing;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Time.Testing;
using Moq;
using Xunit;
using HashAlg = Abblix.Oidc.Server.Features.Hashing.HashAlgorithm;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Utils;
using Abblix.Oidc.Server.Common;

namespace Abblix.Oidc.Server.UnitTests.Features.ClientAuthentication;

public class ClientSecretAuthenticatorTests
{
    private readonly Mock<IClientInfoProvider> _clientInfoProvider;
    private readonly FakeTimeProvider _clock;
    private readonly Mock<IHashService> _hashService;
    private readonly TestClientSecretAuthenticator _authenticator;

    public ClientSecretAuthenticatorTests()
    {
        var logger = new Mock<ILogger<ClientSecretAuthenticator>>();
        _clientInfoProvider = new Mock<IClientInfoProvider>(MockBehavior.Strict);
        _clock = new FakeTimeProvider();
        _hashService = new Mock<IHashService>(MockBehavior.Strict);

        _authenticator = new TestClientSecretAuthenticator(
            logger.Object,
            _clientInfoProvider.Object,
            _clock,
            _hashService.Object);
    }

    private class TestClientSecretAuthenticator(
        ILogger<ClientSecretAuthenticator> logger,
        IClientInfoProvider clientInfoProvider,
        TimeProvider clock,
        IHashService hashService)
        : ClientSecretAuthenticator(logger, clock, hashService)
    {
        public Task<Result<ClientInfo, OidcError>> TestTryAuthenticateAsync(string? clientId, string? secret, string authMethod)
            => TryAuthenticateAsync(SingleIssuer.Tenant, clientInfoProvider, clientId, secret, authMethod);
    }

    private static byte[] ComputeSha256(string value)
    {
        return SHA256.HashData(Encoding.UTF8.GetBytes(value));
    }

    private static byte[] ComputeSha512(string value)
    {
        return SHA512.HashData(Encoding.UTF8.GetBytes(value));
    }

    [Fact]
    public async Task TryAuthenticateAsync_WithNullClientId_ShouldReturnNull()
    {
        string? clientId = null;
        var secret = "test-secret";

        var result = await _authenticator.TestTryAuthenticateAsync(
            clientId, secret, ClientAuthenticationMethods.ClientSecretBasic);

        Assert.False((result).TryGetSuccess(out _));
    }

    [Fact]
    public async Task TryAuthenticateAsync_WithEmptyClientId_ShouldReturnNull()
    {
        var clientId = string.Empty;
        var secret = "test-secret";

        var result = await _authenticator.TestTryAuthenticateAsync(
            clientId, secret, ClientAuthenticationMethods.ClientSecretBasic);

        Assert.False((result).TryGetSuccess(out _));
    }

    [Fact]
    public async Task TryAuthenticateAsync_WithWhitespaceClientId_ShouldReturnNull()
    {
        var clientId = "   ";
        var secret = "test-secret";

        var result = await _authenticator.TestTryAuthenticateAsync(
            clientId, secret, ClientAuthenticationMethods.ClientSecretBasic);

        Assert.False((result).TryGetSuccess(out _));
    }

    [Fact]
    public async Task TryAuthenticateAsync_WithNullSecret_ShouldReturnNull()
    {
        var clientId = "test-client";
        string? secret = null;

        var result = await _authenticator.TestTryAuthenticateAsync(
            clientId, secret, ClientAuthenticationMethods.ClientSecretBasic);

        Assert.False((result).TryGetSuccess(out _));
    }

    [Fact]
    public async Task TryAuthenticateAsync_WithEmptySecret_ShouldReturnNull()
    {
        var clientId = "test-client";
        var secret = string.Empty;

        var result = await _authenticator.TestTryAuthenticateAsync(
            clientId, secret, ClientAuthenticationMethods.ClientSecretBasic);

        Assert.False((result).TryGetSuccess(out _));
    }

    [Fact]
    public async Task TryAuthenticateAsync_WithNonExistentClient_ShouldReturnNull()
    {
        var clientId = "unknown-client";
        var secret = "test-secret";

        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, clientId))
            .ReturnsAsync(ClientAbsence.Unknown);

        var result = await _authenticator.TestTryAuthenticateAsync(
            clientId, secret, ClientAuthenticationMethods.ClientSecretBasic);

        Assert.False((result).TryGetSuccess(out _));
    }

    [Fact]
    public async Task TryAuthenticateAsync_WithClientWithoutSecrets_ShouldReturnNull()
    {
        var clientId = "test-client";
        var secret = "test-secret";
        var clientInfo = new ClientInfo(clientId)
        {
            ClientSecrets = [],
            TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretBasic
        };

        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, clientId))
            .ReturnsAsync(clientInfo);

        var result = await _authenticator.TestTryAuthenticateAsync(
            clientId, secret, ClientAuthenticationMethods.ClientSecretBasic);

        Assert.False((result).TryGetSuccess(out _));
    }

    [Fact]
    public async Task TryAuthenticateAsync_WithWrongAuthMethod_ShouldReturnNull()
    {
        var clientId = "test-client";
        var secret = "test-secret";
        var secretHash = ComputeSha256(secret);
        var clientInfo = new ClientInfo(clientId)
        {
            ClientSecrets = [new ClientSecret { Sha256Hash = secretHash }],
            TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretPost
        };

        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, clientId))
            .ReturnsAsync(clientInfo);

        var result = await _authenticator.TestTryAuthenticateAsync(
            clientId, secret, ClientAuthenticationMethods.ClientSecretBasic);

        Assert.False((result).TryGetSuccess(out _));
    }

    [Fact]
    public async Task TryAuthenticateAsync_WithValidSha256Secret_ShouldReturnClientInfo()
    {
        var clientId = "test-client";
        var secret = "test-secret";
        var secretHash = ComputeSha256(secret);
        var clientInfo = new ClientInfo(clientId)
        {
            ClientSecrets = [new ClientSecret { Sha256Hash = secretHash }],
            TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretBasic
        };

        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, clientId))
            .ReturnsAsync(clientInfo);

        _hashService
            .Setup(h => h.Sha(HashAlg.Sha512, secret))
            .Returns(ComputeSha512(secret));

        _hashService
            .Setup(h => h.Sha(HashAlg.Sha256, secret))
            .Returns(secretHash);

        var result = await _authenticator.TestTryAuthenticateAsync(
            clientId, secret, ClientAuthenticationMethods.ClientSecretBasic);

        Assert.True((result).TryGetSuccess(out _));
        Assert.Equal(clientId, result.GetSuccess().ClientId);
    }

    [Fact]
    public async Task TryAuthenticateAsync_WithValidSha512Secret_ShouldReturnClientInfo()
    {
        var clientId = "test-client";
        var secret = "test-secret";
        var secretHash = ComputeSha512(secret);
        var clientInfo = new ClientInfo(clientId)
        {
            ClientSecrets = [new ClientSecret { Sha512Hash = secretHash }],
            TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretBasic
        };

        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, clientId))
            .ReturnsAsync(clientInfo);

        _hashService
            .Setup(h => h.Sha(HashAlg.Sha512, secret))
            .Returns(secretHash);

        var result = await _authenticator.TestTryAuthenticateAsync(
            clientId, secret, ClientAuthenticationMethods.ClientSecretBasic);

        Assert.True((result).TryGetSuccess(out _));
        Assert.Equal(clientId, result.GetSuccess().ClientId);
    }

    [Fact]
    public async Task TryAuthenticateAsync_WithIncorrectSecret_ShouldReturnNull()
    {
        var clientId = "test-client";
        var correctSecret = "correct-secret";
        var incorrectSecret = "wrong-secret";
        var secretHash = ComputeSha256(correctSecret);
        var clientInfo = new ClientInfo(clientId)
        {
            ClientSecrets = [new ClientSecret { Sha256Hash = secretHash }],
            TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretBasic
        };

        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, clientId))
            .ReturnsAsync(clientInfo);

        _hashService
            .Setup(h => h.Sha(HashAlg.Sha512, incorrectSecret))
            .Returns(ComputeSha512(incorrectSecret));

        _hashService
            .Setup(h => h.Sha(HashAlg.Sha256, incorrectSecret))
            .Returns(ComputeSha256(incorrectSecret));

        var result = await _authenticator.TestTryAuthenticateAsync(
            clientId, incorrectSecret, ClientAuthenticationMethods.ClientSecretBasic);

        Assert.False((result).TryGetSuccess(out _));
    }

    [Fact]
    public async Task TryAuthenticateAsync_WithExpiredSecret_ShouldReturnNull()
    {
        var clientId = "test-client";
        var secret = "test-secret";
        var secretHash = ComputeSha256(secret);
        var expirationTime = _clock.GetUtcNow().AddDays(-1);
        var clientInfo = new ClientInfo(clientId)
        {
            ClientSecrets =
            [
                new ClientSecret
                {
                    Sha256Hash = secretHash,
                    ExpiresAt = expirationTime
                }
            ],
            TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretBasic
        };

        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, clientId))
            .ReturnsAsync(clientInfo);

        _hashService
            .Setup(h => h.Sha(HashAlg.Sha512, secret))
            .Returns(ComputeSha512(secret));

        _hashService
            .Setup(h => h.Sha(HashAlg.Sha256, secret))
            .Returns(secretHash);

        var result = await _authenticator.TestTryAuthenticateAsync(
            clientId, secret, ClientAuthenticationMethods.ClientSecretBasic);

        Assert.False((result).TryGetSuccess(out _));
    }

    [Fact]
    public async Task TryAuthenticateAsync_WithNonExpiredSecret_ShouldReturnClientInfo()
    {
        var clientId = "test-client";
        var secret = "test-secret";
        var secretHash = ComputeSha256(secret);
        var expirationTime = _clock.GetUtcNow().AddDays(30);
        var clientInfo = new ClientInfo(clientId)
        {
            ClientSecrets =
            [
                new ClientSecret
                {
                    Sha256Hash = secretHash,
                    ExpiresAt = expirationTime
                }
            ],
            TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretBasic
        };

        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, clientId))
            .ReturnsAsync(clientInfo);

        _hashService
            .Setup(h => h.Sha(HashAlg.Sha512, secret))
            .Returns(ComputeSha512(secret));

        _hashService
            .Setup(h => h.Sha(HashAlg.Sha256, secret))
            .Returns(secretHash);

        var result = await _authenticator.TestTryAuthenticateAsync(
            clientId, secret, ClientAuthenticationMethods.ClientSecretBasic);

        Assert.True((result).TryGetSuccess(out _));
    }

    [Fact]
    public async Task TryAuthenticateAsync_WithMultipleSecrets_ShouldUseLatestValid()
    {
        var clientId = "test-client";
        var secret = "test-secret";
        var secretHash = ComputeSha256(secret);
        var oldExpiration = _clock.GetUtcNow().AddDays(10);
        var newExpiration = _clock.GetUtcNow().AddDays(30);
        var clientInfo = new ClientInfo(clientId)
        {
            ClientSecrets =
            [
                new ClientSecret { Sha256Hash = secretHash, ExpiresAt = oldExpiration },
                new ClientSecret { Sha256Hash = secretHash, ExpiresAt = newExpiration }
            ],
            TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretBasic
        };

        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, clientId))
            .ReturnsAsync(clientInfo);

        _hashService
            .Setup(h => h.Sha(HashAlg.Sha512, secret))
            .Returns(ComputeSha512(secret));

        _hashService
            .Setup(h => h.Sha(HashAlg.Sha256, secret))
            .Returns(secretHash);

        var result = await _authenticator.TestTryAuthenticateAsync(
            clientId, secret, ClientAuthenticationMethods.ClientSecretBasic);

        Assert.True((result).TryGetSuccess(out _));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ANeverExpiringSecretBesideAnExpiredDuplicate_Authenticates(bool expiredFirst)
    {
        const string clientId = "test-client";
        const string secret = "test-secret";
        var secretHash = ComputeSha256(secret);
        ClientSecret expired = new() { Sha256Hash = secretHash, ExpiresAt = _clock.GetUtcNow().AddDays(-1) };
        ClientSecret neverExpiring = new() { Sha256Hash = secretHash };
        var clientInfo = new ClientInfo(clientId)
        {
            ClientSecrets = expiredFirst ? [expired, neverExpiring] : [neverExpiring, expired],
            TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretBasic,
        };
        _clientInfoProvider.Setup(p => p.FindClientAsync(TestTenant.Matched, clientId)).ReturnsAsync(clientInfo);
        _hashService.Setup(h => h.Sha(HashAlg.Sha512, secret)).Returns(ComputeSha512(secret));
        _hashService.Setup(h => h.Sha(HashAlg.Sha256, secret)).Returns(secretHash);

        var result = await _authenticator.TestTryAuthenticateAsync(
            clientId, secret, ClientAuthenticationMethods.ClientSecretBasic);

        Assert.True(result.TryGetSuccess(out _));
    }

    [Fact]
    public async Task TryAuthenticateAsync_ChecksSha512BeforeSha256()
    {
        var clientId = "test-client";
        var secret = "test-secret";
        var sha512Hash = ComputeSha512(secret);
        var clientInfo = new ClientInfo(clientId)
        {
            ClientSecrets =
            [
                new ClientSecret { Sha512Hash = sha512Hash }
            ],
            TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretBasic
        };

        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, clientId))
            .ReturnsAsync(clientInfo);

        _hashService
            .Setup(h => h.Sha(HashAlg.Sha512, secret))
            .Returns(sha512Hash);

        var result = await _authenticator.TestTryAuthenticateAsync(
            clientId, secret, ClientAuthenticationMethods.ClientSecretBasic);

        Assert.True((result).TryGetSuccess(out _));
        _hashService.Verify(h => h.Sha(HashAlg.Sha256, secret), Times.Never);
    }

    [Fact]
    public async Task TryAuthenticateAsync_ComputesHashLazily()
    {
        var clientId = "test-client";
        var secret = "test-secret";
        var sha256Hash = ComputeSha256(secret);
        var sha512Hash = ComputeSha512(secret);

        var clientInfo = new ClientInfo(clientId)
        {
            ClientSecrets =
            [
                new ClientSecret
                {
                    Sha256Hash = sha256Hash,
                    Sha512Hash = sha512Hash
                }
            ],
            TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretBasic
        };

        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, clientId))
            .ReturnsAsync(clientInfo);

        _hashService
            .Setup(h => h.Sha(HashAlg.Sha512, secret))
            .Returns(sha512Hash);

        _hashService
            .Setup(h => h.Sha(HashAlg.Sha256, secret))
            .Returns(sha256Hash);

        await _authenticator.TestTryAuthenticateAsync(
            clientId, secret, ClientAuthenticationMethods.ClientSecretBasic);

        // Matching does not stop at the first match, so each algorithm the client's secrets use is hashed
        _hashService.Verify(h => h.Sha(HashAlg.Sha512, secret), Times.Once);
        _hashService.Verify(h => h.Sha(HashAlg.Sha256, secret), Times.Once);
    }

    [Fact]
    public async Task TryAuthenticateAsync_WithNoExpiration_ShouldSucceed()
    {
        var clientId = "test-client";
        var secret = "test-secret";
        var secretHash = ComputeSha256(secret);
        var clientInfo = new ClientInfo(clientId)
        {
            ClientSecrets =
            [
                new ClientSecret
                {
                    Sha256Hash = secretHash,
                    ExpiresAt = null
                }
            ],
            TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretBasic
        };

        _clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, clientId))
            .ReturnsAsync(clientInfo);

        _hashService
            .Setup(h => h.Sha(HashAlg.Sha512, secret))
            .Returns(ComputeSha512(secret));

        _hashService
            .Setup(h => h.Sha(HashAlg.Sha256, secret))
            .Returns(secretHash);

        var result = await _authenticator.TestTryAuthenticateAsync(
            clientId, secret, ClientAuthenticationMethods.ClientSecretBasic);

        Assert.True((result).TryGetSuccess(out _));
    }
}
