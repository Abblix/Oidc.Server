// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Threading;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Endpoints.Token.Validation;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Tokens.Revocation;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Token.Validation;

// Redemption must check too: the token side compares issue times and the authorization endpoint judged the session
// once, so a grant outstanding at a revocation would found a refresh family that outlives the cutoff
public class RevokedSessionValidatorTests
{
    private static readonly DateTimeOffset AuthenticatedAt = new(2024, 1, 15, 11, 0, 0, TimeSpan.Zero);

    private readonly Mock<IRevocationCutoffChecker> _cutoffs = new(MockBehavior.Strict);
    private readonly RevokedSessionValidator _validator;

    public RevokedSessionValidatorTests()
    {
        _validator = new RevokedSessionValidator(_cutoffs.Object);
    }

    private static TokenValidationContext Context(string grantType) => new(
        new TokenRequest { GrantType = grantType },
        new ClientRequest { ClientId = TestConstants.DefaultClientId })
    {
        Clients = Mock.Of<IClientInfoProvider>(),
        AuthorizedGrant = new AuthorizedGrant(
            new AuthSession("user_42", "session_7", AuthenticatedAt, "local"),
            new AuthorizationContext(TestConstants.DefaultClientId, [], null)),
    };

    // RFC 6749 section 5.2 defines invalid_grant for a grant that is "invalid, expired, revoked, ..."
    [Theory]
    [InlineData(GrantTypes.AuthorizationCode)]
    [InlineData(GrantTypes.RefreshToken)]
    [InlineData(GrantTypes.DeviceAuthorization)]
    [InlineData(GrantTypes.Ciba)]
    public async Task AGrantRedeemingARevokedSession_IsRefused(string grantType)
    {
        _cutoffs.Setup(c => c.IsSessionRefusedAsync(TestTenant.Matched, It.IsAny<AuthSession>())).ReturnsAsync(true);

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, Context(grantType), CancellationToken.None);

        Assert.NotNull(error);
        Assert.Equal(ErrorCodes.InvalidGrant, error.Error);
    }

    // The control for AGrantRedeemingARevokedSession_IsRefused.
    [Theory]
    [InlineData(GrantTypes.AuthorizationCode)]
    [InlineData(GrantTypes.RefreshToken)]
    [InlineData(GrantTypes.DeviceAuthorization)]
    [InlineData(GrantTypes.Ciba)]
    public async Task AGrantWhoseSessionSurvives_IsAccepted(string grantType)
    {
        _cutoffs.Setup(c => c.IsSessionRefusedAsync(TestTenant.Matched, It.IsAny<AuthSession>())).ReturnsAsync(false);
        _cutoffs.Setup(c => c.IsGrantRefusedAtItsClientAsync(TestTenant.Matched, It.IsAny<AuthorizedGrant>())).ReturnsAsync(false);

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, Context(grantType), CancellationToken.None);

        Assert.Null(error);
    }

    // A refresh token is not asked: its issue time answers at the token side, and measured by its session, having no
    // approval moment, it would refuse a family founded after the end user consented again in that session
    [Theory]
    [InlineData(GrantTypes.AuthorizationCode, true)]
    [InlineData(GrantTypes.DeviceAuthorization, true)]
    [InlineData(GrantTypes.Ciba, true)]
    [InlineData(GrantTypes.RefreshToken, false)]
    public async Task AGrantApprovedBeforeARevocationAtItsClient_IsRefused(string grantType, bool refused)
    {
        _cutoffs.Setup(c => c.IsSessionRefusedAsync(TestTenant.Matched, It.IsAny<AuthSession>())).ReturnsAsync(false);
        _cutoffs.Setup(c => c.IsGrantRefusedAtItsClientAsync(TestTenant.Matched, It.IsAny<AuthorizedGrant>())).ReturnsAsync(true);

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, Context(grantType), CancellationToken.None);

        Assert.Equal(refused ? ErrorCodes.InvalidGrant : null, error?.Error);
    }

    // These grants stamp the authentication time from the current clock, and their subject belongs to another namespace
    // (a client id, a federated issuer's), so matching it against our cutoffs would refuse a stranger
    [Theory]
    [InlineData(GrantTypes.ClientCredentials)]
    [InlineData(GrantTypes.JwtBearer)]
    [InlineData(GrantTypes.Password)]
    public async Task AGrantBuildingItsOwnSession_IsNotAskedAbout(string grantType)
    {
        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, Context(grantType), CancellationToken.None);

        Assert.Null(error);
        _cutoffs.Verify(c => c.IsSessionRefusedAsync(TestTenant.Matched, It.IsAny<AuthSession>()), Times.Never);
    }

    // A token exchange carries the subject token's session, which that token's own validation judges in this request
    [Fact]
    public async Task ATokenExchange_IsNotAskedAbout()
    {
        var error = await _validator.ValidateAsync(
            SingleIssuer.Tenant, Context(GrantTypes.TokenExchange), CancellationToken.None);

        Assert.Null(error);
        _cutoffs.Verify(c => c.IsSessionRefusedAsync(TestTenant.Matched, It.IsAny<AuthSession>()), Times.Never);
    }

    [Fact]
    public async Task ARequestWithNoGrantType_IsNotAskedAbout()
    {
        var context = new TokenValidationContext(
            new TokenRequest(), new ClientRequest { ClientId = TestConstants.DefaultClientId }) { Clients = Mock.Of<IClientInfoProvider>() };

        var error = await _validator.ValidateAsync(SingleIssuer.Tenant, context, CancellationToken.None);

        Assert.Null(error);
        _cutoffs.Verify(c => c.IsSessionRefusedAsync(TestTenant.Matched, It.IsAny<AuthSession>()), Times.Never);
    }
}
