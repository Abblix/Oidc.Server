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
using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Token;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Storages;
using Abblix.Oidc.Server.Features.Tokens;
using Abblix.Oidc.Server.Features.Tokens.Revocation;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Model;
using Microsoft.Extensions.Time.Testing;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Token;

/// <summary>
/// Verifies the authorization-code reuse defense in <see cref="AuthorizationCodeReusePreventingDecorator"/>.
/// The decorator claims the code before delegating to the inner processor, and reads back the tokens
/// written at that key (RFC 6749 section 4.1.2, OAuth 2.0 Security BCP section 4.13). The two split by
/// WHEN the repeat arrives, not by where it comes from: the claim refuses one arriving beside the first,
/// the write-back catches one arriving after it, and both hold however many processes are running - the
/// claim's last-write-wins token check admits at most one caller wherever the callers are.
/// <para>
/// What a second process costs is a winner rather than exclusivity, which is issue 435. Within one
/// process the claim is enough on its own, because the value is read under the same hold of the gate
/// that removes it. Rows for both properties live beside the implementation they belong to.
/// </para>
/// </summary>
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
        new EncodedJsonWebToken(new JsonWebToken(), "access_token_jwt"),
        TokenTypes.Bearer,
        TimeSpan.FromHours(1),
        TokenTypeIdentifiers.AccessToken);

    private static AuthorizedGrant CreateGrant(TokenInfo[]? issuedTokens = null, string? grantId = null)
        => new(
            new AuthSession("subject", "session-1", DateTimeOffset.UnixEpoch, "idp"),
            new AuthorizationContext("client-1", ["openid"], null))
        {
            IssuedTokens = issuedTokens,
            GrantId = grantId,
        };

    /// <summary>
    /// When the code does not come back to the claim made once tokens are issued, the decorator rejects with
    /// invalid_grant and hands over none of them, so no second set of tokens reaches a client. What this row pins is
    /// that outcome, not a reason for it: the claim answers only when this caller ran the protocol to the end with its
    /// own claim still in the store, and everything short of that arrives the same way.
    /// </summary>
    [Fact]
    public async Task UnclaimableCode_IsRejected_WithoutHandingOverTokens()
    {
        // Arrange
        _inner.Setup(p => p.ProcessAsync(It.IsAny<ValidTokenRequest>())).ReturnsAsync(IssuedTokens());
        _codeService
            .Setup(s => s.RemoveAuthorizationCodeAsync(Code))
            .ReturnsAsync(new OidcError(ErrorCodes.InvalidGrant, "Authorization code is invalid"));

        // Act
        var result = await _decorator.ProcessAsync(CreateRequest(CreateGrant()));

        // Assert
        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidGrant, error.Error);
    }

    /// <summary>
    /// When the code already carries issued tokens, the decorator revokes every one by jti and rejects: without issuing
    /// new tokens where the request read them with the code, and without handing over the issued ones where a redemption
    /// recorded them since.
    /// </summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ReusedCode_RevokesPreviouslyIssuedTokens_AndRejects(bool readWithTheCode)
    {
        // Arrange
        _inner.Setup(p => p.ProcessAsync(It.IsAny<ValidTokenRequest>())).ReturnsAsync(IssuedTokens());
        var expiresAt = Now.AddHours(1);
        var issued = new[] { new TokenInfo("access-jti", expiresAt), new TokenInfo("refresh-jti", expiresAt) };
        _codeService.Setup(s => s.RemoveAuthorizationCodeAsync(Code)).ReturnsAsync(CreateGrant(issued));
        _tokenRegistry
            .Setup(r => r.SetStatusAsync(It.IsAny<string>(), JsonWebTokenStatus.Revoked, expiresAt))
            .Returns(Task.CompletedTask);

        // Act
        var result = await _decorator.ProcessAsync(CreateRequest(CreateGrant(readWithTheCode ? issued : null)));

        // Assert
        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidGrant, error.Error);
        _tokenRegistry.Verify(r => r.SetStatusAsync("access-jti", JsonWebTokenStatus.Revoked, expiresAt), Times.Once);
        _tokenRegistry.Verify(r => r.SetStatusAsync("refresh-jti", JsonWebTokenStatus.Revoked, expiresAt), Times.Once);
        _inner.Verify(
            p => p.ProcessAsync(It.IsAny<ValidTokenRequest>()), readWithTheCode ? Times.Never() : Times.Once());
    }

    // RFC 6749 section 4.1.2, RFC 9700 section 4.2.4: a replayed code revokes the refresh token family it
    // founded, for as long as any token of that family could live.
    [Fact]
    public async Task ReusedCode_OfAGrantThatFoundedAFamily_RevokesTheFamily()
    {
        var expiresAt = Now.AddMinutes(10);
        var issued = new[] { new TokenInfo("access-jti", expiresAt), new TokenInfo("refresh-jti", expiresAt) };
        var request = CreateRequest(CreateGrant());
        _inner.Setup(p => p.ProcessAsync(request)).ReturnsAsync(IssuedTokens());
        var familyRevokedUntil =
            Now + request.ClientInfo.RefreshToken.AbsoluteExpiresIn + request.ClientInfo.AccessTokenExpiresIn;
        _codeService
            .Setup(s => s.RemoveAuthorizationCodeAsync(Code))
            .ReturnsAsync(CreateGrant(issued, GrantId));
        _tokenRegistry
            .Setup(r => r.SetStatusAsync(It.IsAny<string>(), JsonWebTokenStatus.Revoked, It.IsAny<DateTimeOffset>()))
            .Returns(Task.CompletedTask);

        var result = await _decorator.ProcessAsync(request);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidGrant, error.Error);
        _tokenRegistry.Verify(
            r => r.SetStatusAsync(GrantId, JsonWebTokenStatus.Revoked, familyRevokedUntil),
            Times.Once);
        _tokenRegistry.Verify(r => r.SetStatusAsync("access-jti", JsonWebTokenStatus.Revoked, expiresAt), Times.Once);
        _tokenRegistry.Verify(r => r.SetStatusAsync("refresh-jti", JsonWebTokenStatus.Revoked, expiresAt), Times.Once);
    }

    // A token issued under longer lifetimes can outlive them, so the latest expiry is the floor of the mark.
    [Fact]
    public async Task ReusedCode_OfAGrantThatFoundedAFamily_RevokesItUntilItsLongestLivedTokenExpires()
    {
        var request = CreateRequest(CreateGrant());
        _inner.Setup(p => p.ProcessAsync(request)).ReturnsAsync(IssuedTokens());
        var familyCeiling =
            Now + request.ClientInfo.RefreshToken.AbsoluteExpiresIn + request.ClientInfo.AccessTokenExpiresIn;
        var longestLived = familyCeiling.AddHours(1);
        var issued = new[] { new TokenInfo("access-jti", Now.AddMinutes(1)), new TokenInfo("refresh-jti", longestLived) };
        _codeService
            .Setup(s => s.RemoveAuthorizationCodeAsync(Code))
            .ReturnsAsync(CreateGrant(issued, GrantId));
        _tokenRegistry
            .Setup(r => r.SetStatusAsync(It.IsAny<string>(), JsonWebTokenStatus.Revoked, It.IsAny<DateTimeOffset>()))
            .Returns(Task.CompletedTask);

        await _decorator.ProcessAsync(request);

        _tokenRegistry.Verify(
            r => r.SetStatusAsync(GrantId, JsonWebTokenStatus.Revoked, longestLived),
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
            .Setup(s => s.RemoveAuthorizationCodeAsync(Code))
            .ReturnsAsync(CreateGrant(issued, GrantId));
        _tokenRegistry
            .Setup(r => r.SetStatusAsync(It.IsAny<string>(), JsonWebTokenStatus.Revoked, It.IsAny<DateTimeOffset>()))
            .Returns(Task.CompletedTask);

        var result = await _decorator.ProcessAsync(CreateRequest(CreateGrant(issued, GrantId)));

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidGrant, error.Error);
        _tokenRegistry.Verify(
            r => r.SetStatusAsync("access-jti", It.IsAny<JsonWebTokenStatus>(), It.IsAny<DateTimeOffset>()),
            Times.Never);
        _tokenRegistry.Verify(
            r => r.SetStatusAsync("refresh-jti", JsonWebTokenStatus.Revoked, refreshExpiresAt), Times.Once);
        _tokenRegistry.Verify(
            r => r.SetStatusAsync(GrantId, JsonWebTokenStatus.Revoked, It.IsAny<DateTimeOffset>()), Times.Once);
    }

    // A later reuse of the code looks for the tokens to revoke on the grant.
    [Fact]
    public async Task WinningRedemption_RecordsItsTokensOnTheGrant()
    {
        var expiresAt = DateTimeOffset.UnixEpoch.AddHours(1);
        var accessToken = new JsonWebToken { Payload = { JwtId = "access-jti", ExpiresAt = expiresAt } };
        var refreshToken = new JsonWebToken
        {
            Payload = { JwtId = "refresh-jti", ExpiresAt = expiresAt, GrantId = GrantId },
        };
        var issued = new TokenIssued(
            new EncodedJsonWebToken(accessToken, "access_token_jwt"),
            TokenTypes.Bearer,
            TimeSpan.FromHours(1),
            TokenTypeIdentifiers.AccessToken)
        {
            RefreshToken = new EncodedJsonWebToken(refreshToken, "refresh_token_jwt"),
        };
        var request = CreateRequest(CreateGrant());

        _codeService.Setup(s => s.RemoveAuthorizationCodeAsync(Code)).ReturnsAsync(CreateGrant());
        _inner.Setup(p => p.ProcessAsync(request)).ReturnsAsync(issued);
        _codeService
            .Setup(s => s.UpdateAuthorizationGrantAsync(
                Code, It.IsAny<AuthorizedGrant>(), request.ClientInfo.AuthorizationCodeExpiresIn))
            .Returns(Task.CompletedTask);

        var result = await _decorator.ProcessAsync(request);

        Assert.True(result.TryGetSuccess(out _));
        _codeService.Verify(s => s.UpdateAuthorizationGrantAsync(
            Code,
            It.Is<AuthorizedGrant>(grant => grant.IssuedTokens != null
                && grant.IssuedTokens.Select(token => token.JwtId).SequenceEqual(new[] { "access-jti", "refresh-jti" })
                && grant.GrantId == GrantId),
            request.ClientInfo.AuthorizationCodeExpiresIn), Times.Once);
    }

    /// <summary>
    /// A request the inner processor refuses, for a resource outside its grant or a scope narrowed to none, leaves the
    /// code unclaimed, so the corrected request redeems it.
    /// </summary>
    [Fact]
    public async Task ARefusalOfTheProcessor_LeavesTheCodeUnclaimed()
    {
        // Arrange
        var innerError = new OidcError(ErrorCodes.InvalidGrant, "inner-marker");
        _inner.Setup(p => p.ProcessAsync(It.IsAny<ValidTokenRequest>())).ReturnsAsync(innerError);

        // Act
        var result = await _decorator.ProcessAsync(CreateRequest(CreateGrant()));

        // Assert: the inner processor's refusal flowed through unchanged, and the strict code service saw no claim
        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal("inner-marker", error.ErrorDescription);
        _codeService.Verify(s => s.RemoveAuthorizationCodeAsync(Code), Times.Never);
    }

    /// <summary>
    /// A non-authorization-code grant (e.g. refresh_token) is passed straight through without a
    /// claim, since the reuse defense applies only to authorization codes.
    /// </summary>
    [Fact]
    public async Task NonAuthorizationCodeGrant_IsPassedThrough()
    {
        // Arrange
        var model = new TokenRequest { GrantType = GrantTypes.RefreshToken };
        var request = new ValidTokenRequest(model, CreateGrant(), new ClientInfo("client-1"), [], []);
        var innerError = new OidcError(ErrorCodes.InvalidGrant, "inner-marker");
        _inner.Setup(p => p.ProcessAsync(request)).ReturnsAsync(innerError);

        // Act
        var result = await _decorator.ProcessAsync(request);

        // Assert
        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal("inner-marker", error.ErrorDescription);
        _codeService.Verify(s => s.RemoveAuthorizationCodeAsync(It.IsAny<string>()), Times.Never);
    }
}
