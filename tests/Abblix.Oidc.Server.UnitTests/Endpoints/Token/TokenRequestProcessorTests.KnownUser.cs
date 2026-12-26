// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server


using System.Collections.Generic;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Token;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.Tokens;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Features.UserInfo;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Abblix.Utils;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Token;

public partial class TokenRequestProcessorTests
{
    // OpenID Connect Core 1.0 section 5.5.1.1: a required acr the session does not meet withholds the ID token too, so a
    // missing one says nothing about the user and the host is asked.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AResponseWithoutTheIdToken_IsIssuedExactlyWhenTheHostKnowsTheUser(bool known)
    {
        var users = new Mock<IUserInfoProvider>(MockBehavior.Strict);
        users
            .Setup(p => p.GetUserInfoAsync(
                It.IsAny<TenantDefinition>(), It.IsAny<AuthSession>(), It.IsAny<IEnumerable<string>>()))
            .ReturnsAsync(known ? new JsonObject() : null);
        var processor = new TokenRequestProcessor(
            _accessTokenService.Object,
            _refreshTokenService.Object,
            _identityTokenService.Object,
            _contextEvaluator.Object,
            _grantIdGenerator.Object,
            users.Object);

        var request = CreateValidTokenRequest([Scopes.OpenId]);
        var authContext = new AuthorizationContext(TestConstants.DefaultClientId, [Scopes.OpenId], null);
        _contextEvaluator
            .Setup(e => e.EvaluateAuthorizationContext(It.IsAny<TenantDefinition>(), request))
            .Returns(authContext);
        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(
                TestTenant.Matched, It.IsAny<AuthSession>(), authContext, request.ClientInfo, null,
                It.IsAny<System.DateTimeOffset?>()))
            .ReturnsAsync(CreateAccessToken());
        _identityTokenService
            .Setup(s => s.CreateIdentityTokenAsync(TestTenant.Matched, It.IsAny<IdentityTokenRequest>()))
            .ReturnsAsync((Result<EncodedJsonWebToken, OidcError>?)null);

        var result = await processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.Equal(known, result.TryGetSuccess(out _));
        if (result.TryGetFailure(out var error))
            Assert.Equal(ErrorCodes.InvalidGrant, error.Error);
    }
}
