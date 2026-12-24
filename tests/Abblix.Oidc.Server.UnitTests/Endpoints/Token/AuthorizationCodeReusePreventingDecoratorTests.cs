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
using Abblix.Oidc.Server.Endpoints.Token;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.Storages;
using Abblix.Oidc.Server.Features.Tokens;
using Abblix.Oidc.Server.Features.Tokens.Revocation;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Model;
using Microsoft.Extensions.Time.Testing;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Token;

// The claim refuses a repeat arriving beside the first redemption, the write-back one arriving after it
// (RFC 6749 section 4.1.2, RFC 9700 section 4.2.4).
public class AuthorizationCodeReusePreventingDecoratorTests
{
    private const string Code = "the-authorization-code";
    private const string GrantId = "the-grant-id";
    private static readonly DateTimeOffset Now = new(2026, 11, 23, 12, 0, 0, TimeSpan.Zero);

    private readonly Mock<ITokenRequestProcessor> _inner = new(MockBehavior.Strict);
    private readonly Mock<ITokenRegistry> _tokenRegistry = new(MockBehavior.Strict);
    private readonly Mock<IAuthorizationCodeService> _codeService = new(MockBehavior.Strict);
    private readonly AuthorizationCodeReusePreventingDecorator _decorator;

    public AuthorizationCodeReusePreventingDecoratorTests()
        => _decorator = new AuthorizationCodeReusePreventingDecorator(
            _inner.Object,
            _tokenRegistry.Object,
            _codeService.Object,
            new GrantRevocation(_tokenRegistry.Object),
            new FakeTimeProvider(Now));

    private static ValidTokenRequest CreateRequest(AuthorizedGrant grant)
    {
        var model = new TokenRequest { GrantType = GrantTypes.AuthorizationCode, Code = Code };
        return new ValidTokenRequest(model, grant, new ClientInfo("client-1"), [], []);
    }

    private static TokenIssued IssuedTokens() => new(
        new EncodedJsonWebToken(new Jwt.JsonWebToken(), "access_token_jwt"),
        TokenTypes.Bearer,
        TimeSpan.FromHours(1),
        new Uri(TokenExchangeTokenTypes.AccessToken));

    private static AuthorizedGrant CreateGrant(TokenInfo[]? issuedTokens = null, string? grantId = null)
        => new(
            new AuthSession("subject", "session-1", DateTimeOffset.UnixEpoch, "idp"),
            new AuthorizationContext("client-1", [Scopes.OpenId], null))
        {
            IssuedTokens = issuedTokens,
            GrantId = grantId,
        };

    // RFC 6749 section 4.1.2, RFC 9700 section 4.2.4: a replayed code revokes the refresh token family it
    // founded, for as long as any token of that family could live.
    [Fact]
    public async Task ReusedCode_OfAGrantThatFoundedAFamily_RevokesTheFamily()
    {
        var expiresAt = Now.AddMinutes(10);
        var issued = new[] { new TokenInfo("access-jti", expiresAt), new TokenInfo("refresh-jti", expiresAt) };
        var request = CreateRequest(CreateGrant());
        _inner.Setup(p => p.ProcessAsync(TestTenant.Matched, request)).ReturnsAsync(IssuedTokens());
        var familyRevokedUntil = Now + request.ClientInfo.RefreshToken.AbsoluteExpiresIn + request.ClientInfo.AccessTokenExpiresIn;
        _codeService
            .Setup(s => s.RemoveAuthorizationCodeAsync(TestTenant.Matched, Code))
            .ReturnsAsync(CreateGrant(issued, GrantId));
        _tokenRegistry
            .Setup(r => r.SetStatusAsync(TestTenant.Matched, It.IsAny<string>(), JsonWebTokenStatus.Revoked, It.IsAny<DateTimeOffset>()))
            .Returns(Task.CompletedTask);

        var result = await _decorator.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidGrant, error.Error);
        _tokenRegistry.Verify(
            r => r.SetStatusAsync(TestTenant.Matched, GrantId, JsonWebTokenStatus.Revoked, familyRevokedUntil),
            Times.Once);
        _tokenRegistry.Verify(r => r.SetStatusAsync(TestTenant.Matched, "access-jti", JsonWebTokenStatus.Revoked, expiresAt), Times.Once);
        _tokenRegistry.Verify(r => r.SetStatusAsync(TestTenant.Matched, "refresh-jti", JsonWebTokenStatus.Revoked, expiresAt), Times.Once);
    }

    // A token issued under longer lifetimes can outlive them, so the latest expiry is the floor of the mark.
    [Fact]
    public async Task ReusedCode_OfAGrantThatFoundedAFamily_RevokesItUntilItsLongestLivedTokenExpires()
    {
        var request = CreateRequest(CreateGrant());
        var familyCeiling = Now + request.ClientInfo.RefreshToken.AbsoluteExpiresIn + request.ClientInfo.AccessTokenExpiresIn;
        var longestLived = familyCeiling.AddHours(1);
        var issued = new[] { new TokenInfo("access-jti", Now.AddMinutes(1)), new TokenInfo("refresh-jti", longestLived) };
        _inner.Setup(p => p.ProcessAsync(TestTenant.Matched, request)).ReturnsAsync(IssuedTokens());
        _codeService
            .Setup(s => s.RemoveAuthorizationCodeAsync(TestTenant.Matched, Code))
            .ReturnsAsync(CreateGrant(issued, GrantId));
        _tokenRegistry
            .Setup(r => r.SetStatusAsync(TestTenant.Matched, It.IsAny<string>(), JsonWebTokenStatus.Revoked, It.IsAny<DateTimeOffset>()))
            .Returns(Task.CompletedTask);

        await _decorator.ProcessAsync(SingleIssuer.Tenant, request);

        _tokenRegistry.Verify(
            r => r.SetStatusAsync(TestTenant.Matched, GrantId, JsonWebTokenStatus.Revoked, longestLived),
            Times.Once);
    }

    // A store may refuse an entry that expires at the current moment or before it.
    [Theory]
    [InlineData(-1)]
    [InlineData(0)]
    public async Task ReusedCode_WhoseAccessTokenHasExpired_RevokesTheRestOfItsGrant(int secondsToExpiry)
    {
        var refreshExpiresAt = Now.AddHours(1);
        var issued = new[]
        {
            new TokenInfo("access-jti", Now.AddSeconds(secondsToExpiry)),
            new TokenInfo("refresh-jti", refreshExpiresAt),
        };
        _codeService
            .Setup(s => s.RemoveAuthorizationCodeAsync(TestTenant.Matched, Code))
            .ReturnsAsync(CreateGrant(issued, GrantId));
        _tokenRegistry
            .Setup(r => r.SetStatusAsync(TestTenant.Matched, It.IsAny<string>(), JsonWebTokenStatus.Revoked, It.IsAny<DateTimeOffset>()))
            .Returns(Task.CompletedTask);

        var result = await _decorator.ProcessAsync(SingleIssuer.Tenant, CreateRequest(CreateGrant(issued, GrantId)));

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidGrant, error.Error);
        _tokenRegistry.Verify(
            r => r.SetStatusAsync(TestTenant.Matched, "access-jti", It.IsAny<JsonWebTokenStatus>(), It.IsAny<DateTimeOffset>()),
            Times.Never);
        _tokenRegistry.Verify(
            r => r.SetStatusAsync(TestTenant.Matched, "refresh-jti", JsonWebTokenStatus.Revoked, refreshExpiresAt), Times.Once);
        _tokenRegistry.Verify(
            r => r.SetStatusAsync(TestTenant.Matched, GrantId, JsonWebTokenStatus.Revoked, It.IsAny<DateTimeOffset>()), Times.Once);
    }

    // Only a caller whose own claim survived the whole run gets tokens; every other case arrives the same way.
    [Fact]
    public async Task UnclaimableCode_IsRejected_WithoutHandingOverTokens()
    {
        _inner.Setup(p => p.ProcessAsync(TestTenant.Matched, It.IsAny<ValidTokenRequest>())).ReturnsAsync(IssuedTokens());
        _codeService
            .Setup(s => s.RemoveAuthorizationCodeAsync(TestTenant.Matched, Code))
            .ReturnsAsync(new OidcError(ErrorCodes.InvalidGrant, "Authorization code is invalid"));

        var result = await _decorator.ProcessAsync(SingleIssuer.Tenant, CreateRequest(CreateGrant()));

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidGrant, error.Error);
    }

    // Reuse is revoked and refused whatever else the processor would refuse the request for.
    [Fact]
    public async Task ReusedCode_RevokesPreviouslyIssuedTokens_AndRejects()
    {
        var expiresAt = Now.AddHours(1);
        var issued = new[] { new TokenInfo("access-jti", expiresAt), new TokenInfo("refresh-jti", expiresAt) };
        _codeService.Setup(s => s.RemoveAuthorizationCodeAsync(TestTenant.Matched, Code)).ReturnsAsync(CreateGrant(issued));
        _tokenRegistry
            .Setup(r => r.SetStatusAsync(TestTenant.Matched, It.IsAny<string>(), JsonWebTokenStatus.Revoked, expiresAt))
            .Returns(Task.CompletedTask);

        var result = await _decorator.ProcessAsync(SingleIssuer.Tenant, CreateRequest(CreateGrant(issued)));

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidGrant, error.Error);
        _tokenRegistry.Verify(r => r.SetStatusAsync(TestTenant.Matched, "access-jti", JsonWebTokenStatus.Revoked, expiresAt), Times.Once);
        _tokenRegistry.Verify(r => r.SetStatusAsync(TestTenant.Matched, "refresh-jti", JsonWebTokenStatus.Revoked, expiresAt), Times.Once);
        _codeService.Verify(s => s.RemoveAuthorizationCodeAsync(TestTenant.Matched, Code), Times.Once);
        _inner.Verify(p => p.ProcessAsync(TestTenant.Matched, It.IsAny<ValidTokenRequest>()), Times.Never);
    }

    // The code stays unclaimed, so the corrected request can redeem it.
    [Fact]
    public async Task ARefusalOfTheProcessor_LeavesTheCodeUnclaimed()
    {
        var innerError = new OidcError(ErrorCodes.InvalidGrant, "inner-marker");
        _inner.Setup(p => p.ProcessAsync(TestTenant.Matched, It.IsAny<ValidTokenRequest>())).ReturnsAsync(innerError);

        var result = await _decorator.ProcessAsync(SingleIssuer.Tenant, CreateRequest(CreateGrant()));

        // The code service is strict, so any claim would fail the test.
        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal("inner-marker", error.ErrorDescription);
        _codeService.Verify(s => s.RemoveAuthorizationCodeAsync(TestTenant.Matched, Code), Times.Never);
    }

    // A later reuse of the code looks for the tokens to revoke on the grant, at the serving tenant.
    [Fact]
    public async Task WinningRedemption_RecordsItsTokensOnTheGrantOfTheServingTenant()
    {
        var expiresAt = DateTimeOffset.UnixEpoch.AddHours(1);
        var accessToken = new Jwt.JsonWebToken { Payload = { JwtId = "access-jti", ExpiresAt = expiresAt } };
        var refreshToken = new Jwt.JsonWebToken { Payload = { JwtId = "refresh-jti", ExpiresAt = expiresAt, GrantId = GrantId } };
        var issued = new TokenIssued(
            new EncodedJsonWebToken(accessToken, "access_token_jwt"),
            TokenTypes.Bearer,
            TimeSpan.FromHours(1),
            new Uri(TokenExchangeTokenTypes.AccessToken))
        {
            RefreshToken = new EncodedJsonWebToken(refreshToken, "refresh_token_jwt"),
        };
        var request = CreateRequest(CreateGrant());

        _codeService.Setup(s => s.RemoveAuthorizationCodeAsync(TestTenant.Matched, Code)).ReturnsAsync(CreateGrant());
        _inner.Setup(p => p.ProcessAsync(TestTenant.Matched, request)).ReturnsAsync(issued);
        _codeService
            .Setup(s => s.UpdateAuthorizationGrantAsync(
                TestTenant.Matched, Code, It.IsAny<AuthorizedGrant>(), request.ClientInfo.AuthorizationCodeExpiresIn))
            .Returns(Task.CompletedTask);

        var result = await _decorator.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.True(result.TryGetSuccess(out _));
        _codeService.Verify(s => s.UpdateAuthorizationGrantAsync(
            TestTenant.Matched,
            Code,
            It.Is<AuthorizedGrant>(grant => grant.IssuedTokens != null
                && grant.IssuedTokens.Select(token => token.JwtId).SequenceEqual(new[] { "access-jti", "refresh-jti" })
                && grant.GrantId == GrantId),
            request.ClientInfo.AuthorizationCodeExpiresIn), Times.Once);
    }

    [Fact]
    public async Task NonAuthorizationCodeGrant_IsPassedThrough()
    {
        var model = new TokenRequest { GrantType = GrantTypes.RefreshToken };
        var request = new ValidTokenRequest(model, CreateGrant(), new ClientInfo("client-1"), [], []);
        var innerError = new OidcError(ErrorCodes.InvalidGrant, "inner-marker");
        _inner.Setup(p => p.ProcessAsync(TestTenant.Matched, request)).ReturnsAsync(innerError);

        var result = await _decorator.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal("inner-marker", error.ErrorDescription);
        _codeService.Verify(s => s.RemoveAuthorizationCodeAsync(It.IsAny<TenantDefinition>(), It.IsAny<string>()), Times.Never);
    }
}
