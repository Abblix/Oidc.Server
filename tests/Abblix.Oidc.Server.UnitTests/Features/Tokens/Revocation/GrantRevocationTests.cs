// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Revocation;
using Abblix.Oidc.Server.Endpoints.Revocation.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Issuer;
using Abblix.Oidc.Server.Features.PairwiseIdentifiers;
using Abblix.Oidc.Server.Features.RandomGenerators;
using Abblix.Oidc.Server.Features.Storages;
using Abblix.Oidc.Server.Features.Tokens;
using Abblix.Oidc.Server.Features.Tokens.Formatters;
using Abblix.Oidc.Server.Features.Tokens.Revocation;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Abblix.Utils;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.Tokens.Revocation;

public class GrantRevocationTests
{
    private const string GrantId = "grant_1";
    private const string ClientId = "client_1";
    private static readonly string Issuer = TestConstants.DefaultIssuer.OriginalString;
    private static readonly DateTimeOffset Start = new(2024, 1, 15, 12, 0, 0, TimeSpan.Zero);

    // Forgets an entry at its expiry, as the storage behind the real registry does.
    private sealed class ExpiringRegistry(TimeProvider clock) : ITokenRegistry
    {
        private readonly Dictionary<string, (JsonWebTokenStatus Status, DateTimeOffset ExpiresAt)> _entries = new();

        public Task<JsonWebTokenStatus> GetStatusAsync(string jwtId)
            => Task.FromResult(
                _entries.TryGetValue(jwtId, out var entry) && clock.GetUtcNow() < entry.ExpiresAt
                    ? entry.Status
                    : JsonWebTokenStatus.Unknown);

        public Task SetStatusAsync(
            string jwtId,
            JsonWebTokenStatus status,
            DateTimeOffset expiresAt)
        {
            _entries[jwtId] = (status, expiresAt);
            return Task.CompletedTask;
        }

        public async Task<bool> TrySetStatusAsync(
            string jwtId,
            JsonWebTokenStatus status,
            DateTimeOffset expiresAt)
        {
            if (await GetStatusAsync(jwtId) != JsonWebTokenStatus.Unknown)
                return false;

            await SetStatusAsync(jwtId, status, expiresAt);
            return true;
        }

        public DateTimeOffset ExpiryOf(string jwtId) => _entries[jwtId].ExpiresAt;
    }

    private readonly FakeTimeProvider _clock = new(Start);
    private readonly ExpiringRegistry _registry;
    private readonly RefreshTokenService _service;
    private readonly RevocationRequestProcessor _processor;
    private readonly TokenStatusValidatorDecorator _check;
    private readonly Mock<IClientInfoProvider> _clients = new();
    private readonly Dictionary<string, JsonWebToken> _issued = new(StringComparer.Ordinal);
    private int _next;

    public GrantRevocationTests()
    {
        _registry = new ExpiringRegistry(_clock);
        var ids = new Mock<ITokenIdGenerator>();
        ids.Setup(generator => generator.GenerateTokenId()).Returns(() => "jti_" + ++_next);
        var formatter = new Mock<IAuthServiceJwtFormatter>();
        formatter
            .Setup(f => f.FormatAsync(It.IsAny<JsonWebToken>(), It.IsAny<ServiceJwtEncryption>()))
            .ReturnsAsync((JsonWebToken jwt, ServiceJwtEncryption _) =>
            {
                _issued[jwt.Payload.JwtId!] = jwt;
                return jwt.Payload.JwtId!;
            });

        _clients.Setup(provider => provider.TryFindClientAsync(ClientId)).ReturnsAsync(() => _client);
        var grants = new GrantRevocation(_registry);
        _grants = grants;

        var options = Options.Create(new OidcOptions());
        var issuers = Mock.Of<IIssuerProvider>(provider => provider.GetIssuer() == Issuer);
        var grantIds = Mock.Of<IGrantIdGenerator>(generator => generator.GenerateGrantId() == GrantId);
        _service = new RefreshTokenService(
            issuers, _clock, ids.Object, grantIds, formatter.Object, _registry, grants, new SubjectTypeConverter(), options);
        _processor = new RevocationRequestProcessor(_registry, grants, _clock);

        var cutoff = new Mock<IRevocationCutoffChecker>();
        cutoff.Setup(checker => checker.CheckAsync(It.IsAny<JsonWebTokenPayload>())).ReturnsAsync((JwtValidationError?)null);
        var validator = new Mock<IJsonWebTokenValidator>();
        validator
            .Setup(inner => inner.ValidateAsync(It.IsAny<string>(), It.IsAny<ValidationParameters>()))
            .ReturnsAsync((string jwt, ValidationParameters _) => _issued[jwt]);
        _check = new TokenStatusValidatorDecorator(
            _registry, cutoff.Object, validator.Object, grants, _clients.Object, issuers);
    }

    private ClientInfo _client = ClientWith(allowReuse: false);
    private readonly GrantRevocation _grants;

    private static ClientInfo ClientWith(bool allowReuse) => new(ClientId)
    {
        AccessTokenExpiresIn = TimeSpan.FromHours(1),
        RefreshToken = new RefreshTokenOptions
        {
            AbsoluteExpiresIn = TimeSpan.FromHours(8),
            SlidingExpiresIn = TimeSpan.FromHours(1),
            AllowReuse = allowReuse,
        },
    };

    private static readonly AuthSession Session = new("user_1", "session_1", Start, "test");
    private static readonly AuthorizationContext Context = new(ClientId, [Scopes.OpenId, Scopes.OfflineAccess], null);

    private async Task<JsonWebToken> RefreshAsync(JsonWebToken? previous)
    {
        var encoded = await _service.CreateRefreshTokenAsync(Session, Context, _client, previous);

        return encoded!.Token;
    }

    private Task RevokeAsync(JsonWebToken token) => _processor.ProcessAsync(
        new ValidRevocationRequest(new RevocationRequest { Token = token.Payload.JwtId! }, token) { ClientInfo = _client });

    private async Task<bool> AcceptedAsync(JsonWebToken token)
        => (await _check.ValidateAsync(token.Payload.JwtId!, new ValidationParameters())).TryGetSuccess(out _);

    private JsonWebToken AccessTokenOfTheGrant()
    {
        var token = new JsonWebToken
        {
            Header = { Type = JsonWebTokenTypes.AccessToken },
            Payload =
            {
                JwtId = "access_" + ++_next,
                IssuedAt = _clock.GetUtcNow(),
                ExpiresAt = _clock.GetUtcNow() + TimeSpan.FromHours(1),
                ClientId = ClientId,
                GrantId = GrantId,
            },
        };
        _issued[token.Payload.JwtId] = token;
        return token;
    }

    [Fact]
    public async Task RevokingOneRefreshTokenOfAReusedGrant_RefusesItsSiblings()
    {
        _client = ClientWith(allowReuse: true);
        var first = await RefreshAsync(null);
        _clock.Advance(TimeSpan.FromMinutes(10));
        var second = await RefreshAsync(first);
        Assert.True(await AcceptedAsync(first));

        await RevokeAsync(second);

        Assert.False(await AcceptedAsync(second));
        Assert.False(await AcceptedAsync(first));
    }

    // RFC 7009 section 2.1.
    [Fact]
    public async Task RevokingARefreshToken_RefusesTheAccessTokensOfItsGrant()
    {
        var refreshToken = await RefreshAsync(null);
        var accessToken = AccessTokenOfTheGrant();
        Assert.True(await AcceptedAsync(accessToken));

        await RevokeAsync(refreshToken);

        Assert.False(await AcceptedAsync(accessToken));
    }

    [Fact]
    public async Task RevokingAnAccessToken_LeavesItsGrant()
    {
        var refreshToken = await RefreshAsync(null);
        var accessToken = AccessTokenOfTheGrant();

        await RevokeAsync(accessToken);

        Assert.False(await AcceptedAsync(accessToken));
        Assert.True(await AcceptedAsync(refreshToken));
    }

    [Fact]
    public async Task AGrantRevokedByAReplay_StaysRevoked_PastTheReplayedTokensExpiry()
    {
        var first = await RefreshAsync(null);
        _clock.Advance(TimeSpan.FromMinutes(30));
        var active = await RefreshAsync(first);
        _clock.Advance(TimeSpan.FromMinutes(10));
        Assert.False(await AcceptedAsync(first));

        _clock.Advance(TimeSpan.FromMinutes(25));
        Assert.True(_clock.GetUtcNow() > first.Payload.ExpiresAt);
        Assert.True(_clock.GetUtcNow() < active.Payload.ExpiresAt);

        Assert.False(await AcceptedAsync(active));
    }

    [Fact]
    public async Task AGrantRevokedByALostSpendRace_StaysRevoked_PastThePresentedTokensExpiry()
    {
        var first = await RefreshAsync(null);
        _clock.Advance(TimeSpan.FromMinutes(30));
        var active = await RefreshAsync(first);

        // A second presentation of the token, spent meanwhile by the first, loses the race to spend it
        Assert.Null(await _service.CreateRefreshTokenAsync(Session, Context, _client, first));

        _clock.Advance(TimeSpan.FromMinutes(35));
        Assert.True(_clock.GetUtcNow() > first.Payload.ExpiresAt);
        Assert.True(_clock.GetUtcNow() < active.Payload.ExpiresAt);

        Assert.False(await AcceptedAsync(active));
    }

    [Fact]
    public async Task AnAccessTokenIssuedNearTheGrantsEnd_IsRefused_AfterItsRefreshTokensExpire()
    {
        _client = ClientWith(allowReuse: true);
        var refreshToken = await RefreshAsync(null);
        while (_clock.GetUtcNow() < Start + TimeSpan.FromHours(7.5))
        {
            _clock.Advance(TimeSpan.FromMinutes(50));
            refreshToken = await RefreshAsync(refreshToken);
        }

        Assert.True(await AcceptedAsync(refreshToken));
        var accessToken = AccessTokenOfTheGrant();
        _clock.Advance(TimeSpan.FromMinutes(15));

        await RevokeAsync(refreshToken);
        _clock.Advance(TimeSpan.FromMinutes(20));
        Assert.True(_clock.GetUtcNow() > Start + TimeSpan.FromHours(8));
        Assert.True(_clock.GetUtcNow() < accessToken.Payload.ExpiresAt);

        Assert.False(await AcceptedAsync(accessToken));
    }

    [Theory]
    [InlineData(false, true)]
    [InlineData(true, false)]
    public async Task WithoutTheClientOrTheFirstIssuance_TheGrantIsRevokedUntilThePresentedTokensExpiry(
        bool knownClient,
        bool withIssueTime)
    {
        var refreshToken = await RefreshAsync(null);
        if (!withIssueTime)
            refreshToken.Payload.IssuedAt = null;

        // The client is handed by the caller: the revocation endpoint's caller is the token's own, while a replay
        // found in the token's records looks it up and may find none
        if (knownClient)
            await RevokeAsync(refreshToken);
        else
            await _grants.RevokeAsync(refreshToken.Payload, client: null);

        Assert.Equal(refreshToken.Payload.ExpiresAt, _registry.ExpiryOf(GrantId));
    }

    [Fact]
    public async Task AGrantRevokedAtTheEndpoint_StaysRevoked_PastThePresentedTokensExpiry()
    {
        _client = ClientWith(allowReuse: true);
        var first = await RefreshAsync(null);
        _clock.Advance(TimeSpan.FromMinutes(50));
        var later = await RefreshAsync(first);

        await RevokeAsync(first);
        _clock.Advance(TimeSpan.FromMinutes(20));
        Assert.True(_clock.GetUtcNow() > first.Payload.ExpiresAt);

        Assert.False(await AcceptedAsync(later));
    }
}
