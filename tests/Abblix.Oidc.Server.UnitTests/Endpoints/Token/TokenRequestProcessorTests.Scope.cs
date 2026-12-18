// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Net.Http;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Token;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.RandomGenerators;
using Abblix.Oidc.Server.Features.Tokens;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Token;

public partial class TokenRequestProcessorTests
{
    // RFC 6749 section 5.1 lets a client read a response naming no scope as granted as requested, so an ignored
    // offline_access that leaves none is refused with invalid_scope.
    [Fact]
    public async Task ProcessAsync_ATokenRequestNamingOnlyAnIgnoredOfflineAccess_IsRefusedWithInvalidScope()
    {
        var request = new ValidTokenRequest(
            new TokenRequest { GrantType = GrantTypes.Password, Scope = [Scopes.OfflineAccess] },
            CreateAuthorizedGrant([Scopes.OfflineAccess]),
            new ClientInfo(TestConstants.DefaultClientId)
            {
                OfflineAccess = OfflineAccess.ConsentRequired,
                AllowedGrantTypes = [GrantTypes.Password],
            },
            [],
            []);
        _contextEvaluator
            .Setup(e => e.EvaluateAuthorizationContext(It.IsAny<TenantDefinition>(), request))
            .Returns(new AuthorizationContext(TestConstants.DefaultClientId, [Scopes.OfflineAccess], null));
        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(
                TestTenant.Matched, It.IsAny<AuthSession>(), It.IsAny<AuthorizationContext>(),
                request.ClientInfo, null, It.IsAny<DateTimeOffset?>()))
            .ReturnsAsync(CreateAccessToken(TimeSpan.FromMinutes(10), scope: []));

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidScope, error.Error);
        _refreshTokenService.VerifyNoOtherCalls();
    }

    // RFC 6749 section 5.2 invalid_scope, not a token of no scope, which section 5.1 would let the client read
    // as granted as requested.
    [Theory]
    [InlineData(Scopes.OfflineAccess)]
    [InlineData(AccessTokenScope)]
    public async Task ProcessAsync_RequestedScopesAllDropped_IsRefusedWithInvalidScope(string requested)
    {
        var request = new ValidTokenRequest(
            CreateTokenRequest(),
            CreateAuthorizedGrant([requested]),
            new ClientInfo(TestConstants.DefaultClientId) { OfflineAccess = OfflineAccess.Disabled },
            [],
            []);
        _contextEvaluator
            .Setup(e => e.EvaluateAuthorizationContext(It.IsAny<TenantDefinition>(), request))
            .Returns(new AuthorizationContext(TestConstants.DefaultClientId, [requested], null));
        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(
                TestTenant.Matched, It.IsAny<AuthSession>(), It.IsAny<AuthorizationContext>(),
                request.ClientInfo, null, It.IsAny<DateTimeOffset?>()))
            .ReturnsAsync(CreateAccessToken(TimeSpan.FromMinutes(10), scope: []));

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(ErrorCodes.InvalidScope, error.Error);
        _refreshTokenService.VerifyNoOtherCalls();
        _identityTokenService.VerifyNoOtherCalls();
    }

    // A scope the server supplied, narrowed away, leaves a client that asked for none: a token with no scope.
    [Theory]
    [InlineData(GrantTypes.TokenExchange)]
    [InlineData(GrantTypes.ClientCredentials)]
    public async Task ProcessAsync_ScopeSuppliedByTheServerNarrowedAway_IsIssuedATokenWithNoScope(string grantType)
    {
        var request = new ValidTokenRequest(
            new TokenRequest { GrantType = grantType },
            CreateAuthorizedGrant([AccessTokenScope]),
            new ClientInfo(TestConstants.DefaultClientId),
            [],
            []);
        _contextEvaluator
            .Setup(e => e.EvaluateAuthorizationContext(It.IsAny<TenantDefinition>(), request))
            .Returns(new AuthorizationContext(TestConstants.DefaultClientId, [AccessTokenScope], null));
        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(
                TestTenant.Matched, It.IsAny<AuthSession>(), It.IsAny<AuthorizationContext>(),
                request.ClientInfo, null, It.IsAny<DateTimeOffset?>()))
            .ReturnsAsync(CreateAccessToken(TimeSpan.FromMinutes(10), scope: []));

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.True(result.TryGetSuccess(out _));
    }

    // The default-scope mark means the client asked for nothing, so narrowing that default away refuses nothing.
    [Theory]
    [InlineData(GrantTypes.AuthorizationCode)]
    [InlineData(GrantTypes.DeviceAuthorization)]
    [InlineData(GrantTypes.Ciba)]
    public async Task ProcessAsync_DefaultScopeFromTheAuthorizationStepNarrowedAway_IsIssuedATokenWithNoScope(
        string grantType)
    {
        var context = new AuthorizationContext(TestConstants.DefaultClientId, [AccessTokenScope], null)
        {
            ClientNamedNoScope = true,
        };
        var request = new ValidTokenRequest(
            new TokenRequest { GrantType = grantType },
            new AuthorizedGrant(CreateAuthSession(), context),
            new ClientInfo(TestConstants.DefaultClientId),
            [],
            []);
        _contextEvaluator.Setup(e => e.EvaluateAuthorizationContext(It.IsAny<TenantDefinition>(), request)).Returns(context);
        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(
                TestTenant.Matched, It.IsAny<AuthSession>(), It.IsAny<AuthorizationContext>(),
                request.ClientInfo, null, It.IsAny<DateTimeOffset?>()))
            .ReturnsAsync(CreateAccessToken(TimeSpan.FromMinutes(10), scope: []));

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.True(result.TryGetSuccess(out _));
    }

    // The refusal is about scopes asked for and dropped, not about a token carrying none.
    [Fact]
    public async Task ProcessAsync_NoScopeRequested_IsIssuedATokenWithNoScope()
    {
        var request = CreateValidTokenRequest([]);
        _contextEvaluator
            .Setup(e => e.EvaluateAuthorizationContext(It.IsAny<TenantDefinition>(), request))
            .Returns(new AuthorizationContext(TestConstants.DefaultClientId, [], null));
        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(
                TestTenant.Matched, It.IsAny<AuthSession>(), It.IsAny<AuthorizationContext>(),
                request.ClientInfo, null, It.IsAny<DateTimeOffset?>()))
            .ReturnsAsync(CreateAccessToken(TimeSpan.FromMinutes(10), scope: []));

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.True(result.TryGetSuccess(out _));
    }
}
