// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Revocation;
using Abblix.Oidc.Server.Endpoints.Revocation.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.RandomGenerators;
using Abblix.Oidc.Server.Features.Storages;
using Abblix.Oidc.Server.Features.Tokens.Revocation;
using Abblix.Oidc.Server.Model;
using Microsoft.Extensions.Time.Testing;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Revocation;

public class RevocationRequestProcessorTests
{
    private readonly Mock<ITokenRegistry> _tokenRegistry;
    private readonly FakeTimeProvider _clock;
    private readonly RevocationRequestProcessor _processor;
    private readonly Mock<IClientInfoManager> _registrations = new(MockBehavior.Strict);

    public RevocationRequestProcessorTests()
    {
        _tokenRegistry = new Mock<ITokenRegistry>(MockBehavior.Strict);
        _clock = new FakeTimeProvider();
        _processor = new RevocationRequestProcessor(
            _tokenRegistry.Object,
            new GrantRevocation(_tokenRegistry.Object),
            new RegistrationAccessTokenRevocation(_registrations.Object, Mock.Of<ITokenIdGenerator>(), new RegistrationAccessTokenBinding(_registrations.Object)),
            _clock);
    }

    private static RevocationRequest CreateRevocationRequest() => new()
    {
        Token = "token_to_revoke",
        TokenTypeHint = TokenTypeHints.AccessToken,
    };

    private JsonWebToken CreateValidToken(string jwtId = "token_id_123")
    {
        var token = new JsonWebToken();
        token.Payload.JwtId = jwtId;
        token.Payload.ExpiresAt = _clock.GetUtcNow().AddHours(1);
        return token;
    }

    private static ValidRevocationRequest CreateValidRevocationRequest(
        RevocationRequest request,
        JsonWebToken? token = null)
    {
        return token is null
            ? ValidRevocationRequest.InvalidToken(request)
            : new ValidRevocationRequest(request, token, new ClientInfo("client_1"));
    }

    [Fact]
    public async Task ProcessAsync_WithValidToken_ShouldRevokeToken()
    {
        var request = CreateRevocationRequest();
        var token = CreateValidToken();
        var validRequest = CreateValidRevocationRequest(request, token);

        _tokenRegistry
            .Setup(r => r.SetStatusAsync(
                TestTenant.Matched,
                token.Payload.JwtId!,
                JsonWebTokenStatus.Revoked,
                token.Payload.ExpiresAt!.Value))
            .Returns(Task.CompletedTask);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, validRequest);

        Assert.True(result.TryGetSuccess(out var revoked));
        Assert.Equal(token.Payload.JwtId, revoked.TokenId);
        _tokenRegistry.Verify(
            r => r.SetStatusAsync(
                TestTenant.Matched,
                token.Payload.JwtId!,
                JsonWebTokenStatus.Revoked,
                token.Payload.ExpiresAt!.Value),
            Times.Once);
    }

    // RFC 7009 section 2.2: revoking an invalid token succeeds.
    [Fact]
    public async Task ProcessAsync_WithNullToken_ShouldSucceedWithoutRegistryUpdate()
    {
        var request = CreateRevocationRequest();
        var validRequest = CreateValidRevocationRequest(request);
        var now = _clock.GetUtcNow();

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, validRequest);

        Assert.True(result.TryGetSuccess(out var revoked));
        Assert.Null(revoked.TokenId);
        Assert.Equal(request.TokenTypeHint, revoked.TokenTypeHint);
        Assert.Equal(now, revoked.RevokedAt);
        _tokenRegistry.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task ProcessAsync_ShouldUseClockForRevokedAt()
    {
        var request = CreateRevocationRequest();
        var token = CreateValidToken();
        var validRequest = CreateValidRevocationRequest(request, token);
        var now = new DateTimeOffset(2025, 11, 7, 12, 0, 0, TimeSpan.Zero);
        _clock.SetUtcNow(now);

        _tokenRegistry
            .Setup(r => r.SetStatusAsync(
                TestTenant.Matched,
                It.IsAny<string>(),
                JsonWebTokenStatus.Revoked,
                It.IsAny<DateTimeOffset>()))
            .Returns(Task.CompletedTask);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, validRequest);

        Assert.True(result.TryGetSuccess(out var revoked));
        Assert.Equal(now, revoked.RevokedAt);
    }

    [Fact]
    public async Task ProcessAsync_ShouldSetStatusToRevoked()
    {
        var request = CreateRevocationRequest();
        var token = CreateValidToken();
        var validRequest = CreateValidRevocationRequest(request, token);

        _tokenRegistry
            .Setup(r => r.SetStatusAsync(
                TestTenant.Matched,
                token.Payload.JwtId!,
                JsonWebTokenStatus.Revoked,
                token.Payload.ExpiresAt!.Value))
            .Returns(Task.CompletedTask);

        await _processor.ProcessAsync(SingleIssuer.Tenant, validRequest);

        _tokenRegistry.Verify(
            r => r.SetStatusAsync(
                TestTenant.Matched,
                It.IsAny<string>(),
                JsonWebTokenStatus.Revoked,
                It.IsAny<DateTimeOffset>()),
            Times.Once);
    }

    [Fact]
    public async Task ProcessAsync_ShouldReturnTokenIdFromPayload()
    {
        var request = CreateRevocationRequest();
        var token = CreateValidToken("custom_jwt_id_456");
        var validRequest = CreateValidRevocationRequest(request, token);

        _tokenRegistry
            .Setup(r => r.SetStatusAsync(
                TestTenant.Matched,
                It.IsAny<string>(),
                JsonWebTokenStatus.Revoked,
                It.IsAny<DateTimeOffset>()))
            .Returns(Task.CompletedTask);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, validRequest);

        Assert.True(result.TryGetSuccess(out var revoked));
        Assert.Equal("custom_jwt_id_456", revoked.TokenId);
    }

    [Fact]
    public async Task ProcessAsync_ShouldReturnTokenTypeHintFromRequest()
    {
        var request = new RevocationRequest
        {
            Token = "token_to_revoke",
            TokenTypeHint = TokenTypeHints.RefreshToken,
        };
        var token = CreateValidToken();
        var validRequest = CreateValidRevocationRequest(request, token);

        _tokenRegistry
            .Setup(r => r.SetStatusAsync(
                TestTenant.Matched,
                It.IsAny<string>(),
                JsonWebTokenStatus.Revoked,
                It.IsAny<DateTimeOffset>()))
            .Returns(Task.CompletedTask);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, validRequest);

        Assert.True(result.TryGetSuccess(out var revoked));
        Assert.Equal(TokenTypeHints.RefreshToken, revoked.TokenTypeHint);
    }

    [Fact]
    public async Task ProcessAsync_ShouldUseTokenExpiresAtForRegistry()
    {
        var request = CreateRevocationRequest();
        var token = CreateValidToken();
        var expiresAt = _clock.GetUtcNow().AddHours(2);
        token.Payload.ExpiresAt = expiresAt;
        var validRequest = CreateValidRevocationRequest(request, token);
        DateTimeOffset? capturedExpiresAt = null;

        _tokenRegistry
            .Setup(r => r.SetStatusAsync(
                TestTenant.Matched,
                token.Payload.JwtId!,
                JsonWebTokenStatus.Revoked,
                It.IsAny<DateTimeOffset>()))
            .Callback<TenantDefinition, string, JsonWebTokenStatus, DateTimeOffset>((_, _, _, exp) => capturedExpiresAt = exp)
            .Returns(Task.CompletedTask);

        await _processor.ProcessAsync(SingleIssuer.Tenant, validRequest);

        Assert.NotNull(capturedExpiresAt);
        // JWT timestamps are in seconds, so compare with second precision
        var expectedSeconds = new DateTimeOffset(expiresAt.Year, expiresAt.Month, expiresAt.Day,
            expiresAt.Hour, expiresAt.Minute, expiresAt.Second, expiresAt.Offset);
        var actualSeconds = new DateTimeOffset(capturedExpiresAt.Value.Year, capturedExpiresAt.Value.Month,
            capturedExpiresAt.Value.Day, capturedExpiresAt.Value.Hour, capturedExpiresAt.Value.Minute,
            capturedExpiresAt.Value.Second, capturedExpiresAt.Value.Offset);
        Assert.Equal(expectedSeconds, actualSeconds);
        _tokenRegistry.Verify(
            r => r.SetStatusAsync(
                TestTenant.Matched,
                It.IsAny<string>(),
                JsonWebTokenStatus.Revoked,
                It.IsAny<DateTimeOffset>()),
            Times.Once);
    }

    [Fact]
    public async Task ProcessAsync_WithNullJwtId_ShouldNotUpdateRegistry()
    {
        var request = CreateRevocationRequest();
        var token = new JsonWebToken();
        token.Payload.JwtId = null;
        token.Payload.ExpiresAt = _clock.GetUtcNow().AddHours(1);
        var validRequest = CreateValidRevocationRequest(request, token);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, validRequest);

        Assert.True(result.TryGetSuccess(out var revoked));
        Assert.Null(revoked.TokenId);
        _tokenRegistry.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task ProcessAsync_WithNullExpiresAt_ShouldNotUpdateRegistry()
    {
        var request = CreateRevocationRequest();
        var token = new JsonWebToken();
        token.Payload.JwtId = "token_id_123";
        token.Payload.ExpiresAt = null;
        var validRequest = CreateValidRevocationRequest(request, token);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, validRequest);

        Assert.True(result.TryGetSuccess(out var revoked));
        Assert.Equal("token_id_123", revoked.TokenId);
        _tokenRegistry.VerifyNoOtherCalls();
    }

    // RFC 7009 section 2.2: the endpoint answers success whether or not the token was valid.
    [Fact]
    public async Task ProcessAsync_ShouldAlwaysSucceed()
    {
        var request = CreateRevocationRequest();
        var validRequest = CreateValidRevocationRequest(request);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, validRequest);

        Assert.True(result.TryGetSuccess(out _));
    }

    [Fact]
    public async Task ProcessAsync_WithValidToken_ShouldCallRegistryOnce()
    {
        var request = CreateRevocationRequest();
        var token = CreateValidToken();
        var validRequest = CreateValidRevocationRequest(request, token);

        _tokenRegistry
            .Setup(r => r.SetStatusAsync(
                TestTenant.Matched,
                It.IsAny<string>(),
                JsonWebTokenStatus.Revoked,
                It.IsAny<DateTimeOffset>()))
            .Returns(Task.CompletedTask);

        await _processor.ProcessAsync(SingleIssuer.Tenant, validRequest);

        _tokenRegistry.Verify(
            r => r.SetStatusAsync(
                TestTenant.Matched,
                It.IsAny<string>(),
                It.IsAny<JsonWebTokenStatus>(),
                It.IsAny<DateTimeOffset>()),
            Times.Once);
    }

    [Fact]
    public async Task ProcessAsync_WithDifferentTokens_ShouldRevokeEachCorrectly()
    {
        var request1 = CreateRevocationRequest();
        var token1 = CreateValidToken("token_1");
        var validRequest1 = CreateValidRevocationRequest(request1, token1);

        var request2 = CreateRevocationRequest();
        var token2 = CreateValidToken("token_2");
        var validRequest2 = CreateValidRevocationRequest(request2, token2);

        _tokenRegistry
            .Setup(r => r.SetStatusAsync(
                TestTenant.Matched,
                "token_1",
                JsonWebTokenStatus.Revoked,
                token1.Payload.ExpiresAt!.Value))
            .Returns(Task.CompletedTask);

        _tokenRegistry
            .Setup(r => r.SetStatusAsync(
                TestTenant.Matched,
                "token_2",
                JsonWebTokenStatus.Revoked,
                token2.Payload.ExpiresAt!.Value))
            .Returns(Task.CompletedTask);

        var result1 = await _processor.ProcessAsync(SingleIssuer.Tenant, validRequest1);
        var result2 = await _processor.ProcessAsync(SingleIssuer.Tenant, validRequest2);

        Assert.True(result1.TryGetSuccess(out var revoked1));
        Assert.True(result2.TryGetSuccess(out var revoked2));
        Assert.Equal("token_1", revoked1.TokenId);
        Assert.Equal("token_2", revoked2.TokenId);
        _tokenRegistry.Verify(
            r => r.SetStatusAsync(TestTenant.Matched, "token_1", JsonWebTokenStatus.Revoked, It.IsAny<DateTimeOffset>()),
            Times.Once);
        _tokenRegistry.Verify(
            r => r.SetStatusAsync(TestTenant.Matched, "token_2", JsonWebTokenStatus.Revoked, It.IsAny<DateTimeOffset>()),
            Times.Once);
    }

    // The configuration endpoint reads the registration, so revocation happens there; introspection reads the
    // registry, which records the token too only if it was issued with an expiry.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ProcessAsync_WithRegistrationAccessToken_RevokesItAtItsRegistrationAndRecordsAnExpiringOne(
        bool expires)
    {
        var token = CreateValidToken();
        token.Header.Type = JwtTypes.RegistrationAccessToken;
        token.Payload.Subject = "client_1";
        if (!expires)
            token.Payload.ExpiresAt = null;

        var registration = new RegisteredClient(new ClientInfo("client_1"), "another_token_id");
        _registrations
            .Setup(manager => manager.TryFindRegisteredClientAsync(TestTenant.Matched, "client_1"))
            .ReturnsAsync(registration);
        if (expires)
        {
            _tokenRegistry
                .Setup(r => r.SetStatusAsync(
                    TestTenant.Matched,
                    token.Payload.JwtId!,
                    JsonWebTokenStatus.Revoked,
                    token.Payload.ExpiresAt!.Value))
                .Returns(Task.CompletedTask);
        }

        var result = await _processor.ProcessAsync(
            SingleIssuer.Tenant, CreateValidRevocationRequest(CreateRevocationRequest(), token));

        Assert.True(result.TryGetSuccess(out _));
        _registrations.VerifyAll();
        _tokenRegistry.VerifyAll();
        _tokenRegistry.VerifyNoOtherCalls();
    }
}
