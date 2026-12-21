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
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Endpoints.Token.Grants;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Endpoints.Token.Validation;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.TokenExchange;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Abblix.Utils;
using Microsoft.Extensions.DependencyInjection;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.Token;

public partial class TokenRequestProcessorTests
{
    public static TheoryData<string> Clients =>
    [
        NotStated, CodeOnly, CodeAndRefresh, CodeAndExchange,
        CodeAndExchangeOfAccessTokens, CodeAndExchangeForbidden,
    ];

    private const string NotStated = "grant types not stated";
    private const string CodeOnly = "authorization code only";
    private const string CodeAndRefresh = "authorization code and refresh token";
    private const string CodeAndExchange = "authorization code and token exchange of any token type";
    private const string CodeAndExchangeOfAccessTokens = "authorization code and token exchange of access tokens";
    private const string CodeAndExchangeForbidden = "authorization code and token exchange of no token type";

    private static readonly string[] CodeAndRefreshGrants = [GrantTypes.AuthorizationCode, GrantTypes.RefreshToken];
    private static readonly string[] CodeAndExchangeGrants = [GrantTypes.AuthorizationCode, GrantTypes.TokenExchange];

    private static ClientInfo ClientNamed(string name)
    {
        var client = new ClientInfo(TestConstants.DefaultClientId) { OfflineAccess = OfflineAccess.ConsentRequired };
        switch (name)
        {
            case NotStated:
                return client;

            case CodeOnly:
                return client with { AllowedGrantTypes = [GrantTypes.AuthorizationCode] };

            case CodeAndRefresh:
                return client with { AllowedGrantTypes = CodeAndRefreshGrants };

            case CodeAndExchange:
                return client with { AllowedGrantTypes = CodeAndExchangeGrants };

            case CodeAndExchangeOfAccessTokens:
                return client with
                {
                    AllowedGrantTypes = CodeAndExchangeGrants,
                    TokenExchangeAllowedSubjectTokenTypes = [new Uri(TokenExchangeTokenTypes.AccessToken)],
                };

            case CodeAndExchangeForbidden:
                return client with
                {
                    AllowedGrantTypes = CodeAndExchangeGrants,
                    TokenExchangeAllowedSubjectTokenTypes = [],
                };

            default:
                throw new ArgumentOutOfRangeException(nameof(name), name, "An unknown client.");
        }
    }

    // RFC 7591 section 2: grant_types name what the client can use at the token endpoint. A refresh token is
    // issued only where that endpoint would take it, by refresh or by exchange (RFC 8693 section 3).
    [Theory]
    [MemberData(nameof(Clients))]
    public async Task ACodeExchange_IssuesARefreshToken_ExactlyWhenTheTokenEndpointTakesItFromTheClient(string name)
    {
        var clientInfo = ClientNamed(name);

        var redeemable = await GrantAccepts(clientInfo, GrantTypes.RefreshToken) ||
                         await GrantAccepts(clientInfo, GrantTypes.TokenExchange) &&
                         await ExchangeTakesRefreshTokenFrom(clientInfo);
        var refreshTokenIssued = await CodeExchangeIssuesRefreshToken(clientInfo);

        Assert.Equal(redeemable, refreshTokenIssued);
        Assert.Equal(name is CodeAndRefresh or CodeAndExchange, refreshTokenIssued);
    }

    // True once the handler resolves the token, which is past every client check it makes first.
    private static async Task<bool> ExchangeTakesRefreshTokenFrom(ClientInfo clientInfo)
    {
        var resolved = false;
        var resolver = new Mock<ISubjectTokenResolver>(MockBehavior.Strict);
        resolver
            .Setup(r => r.ResolveAsync(
                It.IsAny<TenantDefinition>(), clientInfo, It.IsAny<IClientInfoProvider>(), It.IsAny<string>(), It.IsAny<Uri>(),
                It.IsAny<CancellationToken>()))
            .Callback(() => resolved = true)
            .ReturnsAsync(new OidcError(ErrorCodes.InvalidGrant, "Not resolved in this test."));

        var services = new ServiceCollection();
        services.AddKeyedSingleton(TokenExchangeTokenTypes.RefreshToken, resolver.Object);
        await using var provider = services.BuildServiceProvider();

        var handler = new TokenExchangeGrantHandler(provider);
        await handler.AuthorizeAsync(
            SingleIssuer.Tenant,
            new TokenRequest
            {
                GrantType = GrantTypes.TokenExchange,
                SubjectToken = "refresh_token_jwt",
                SubjectTokenType = new Uri(TokenExchangeTokenTypes.RefreshToken),
            },
            clientInfo,
            Mock.Of<IClientInfoProvider>(), TestContext.Current.CancellationToken);

        return resolved;
    }

    private static async Task<bool> GrantAccepts(ClientInfo clientInfo, string grantType)
    {
        var grantHandler = new Mock<IAuthorizationGrantHandler>(MockBehavior.Strict);
        grantHandler.Setup(h => h.GrantTypesSupported).Returns([grantType]);
        grantHandler
            .Setup(h => h.AuthorizeAsync(
                It.IsAny<TenantDefinition>(), It.IsAny<TokenRequest>(), clientInfo, It.IsAny<IClientInfoProvider>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync((Result<AuthorizedGrant, OidcError>)CreateAuthorizedGrant([Scopes.OfflineAccess]));

        var context = new TokenValidationContext(
            new TokenRequest { GrantType = grantType },
            new ClientRequest())
        {
            Clients = Mock.Of<IClientInfoProvider>(),
            ClientInfo = clientInfo,
        };

        var error = await new AuthorizationGrantValidator(grantHandler.Object)
            .ValidateAsync(SingleIssuer.Tenant, context, TestContext.Current.CancellationToken);

        return error switch
        {
            null => true,
            { Error: ErrorCodes.UnauthorizedClient } => false,
            _ => throw new InvalidOperationException($"The {grantType} grant failed for another reason: {error.Error}."),
        };
    }

    private async Task<bool> CodeExchangeIssuesRefreshToken(ClientInfo clientInfo)
    {
        var scopes = new[] { Scopes.OfflineAccess };
        var request = new ValidTokenRequest(CreateTokenRequest(), CreateAuthorizedGrant(scopes), clientInfo, [], []);
        var authContext = new AuthorizationContext(TestConstants.DefaultClientId, scopes, null);

        _contextEvaluator
            .Setup(e => e.EvaluateAuthorizationContext(It.IsAny<TenantDefinition>(), request))
            .Returns(authContext);
        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(
                TestTenant.Matched, It.IsAny<AuthSession>(), It.IsAny<AuthorizationContext>(), clientInfo,
                It.IsAny<string?>(), It.IsAny<DateTimeOffset?>()))
            .ReturnsAsync(CreateAccessToken());
        _refreshTokenService
            .Setup(s => s.CreateRefreshTokenAsync(
                TestTenant.Matched, It.IsAny<AuthSession>(), It.IsAny<AuthorizationContext>(), clientInfo, null,
                NewGrantId))
            .ReturnsAsync(CreateRefreshToken());

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.True(result.TryGetSuccess(out var issued));
        return issued.RefreshToken is not null;
    }

    // RFC 9700 section 4.14.2 spends a rotated token; the successor keeps its scope (RFC 6749 section 6).
    [Fact]
    public async Task ProcessAsync_RefreshNamingANarrowerScope_StillRenewsAndSpendsARotatingToken()
    {
        var existingRefreshToken = new Jwt.JsonWebToken { Payload = { GrantId = ExistingGrantId } };
        var authSession = CreateAuthSession();
        const string apiScope = "api";
        var grantContext = new AuthorizationContext(TestConstants.DefaultClientId, [apiScope, Scopes.OfflineAccess], null);
        var narrowedContext = grantContext with { Scope = [apiScope] };
        var request = new ValidTokenRequest(
            CreateTokenRequest(),
            new RefreshTokenAuthorizedGrant(authSession, grantContext, existingRefreshToken),
            RefreshingClient(),
            [],
            []);

        _contextEvaluator
            .Setup(e => e.EvaluateAuthorizationContext(It.IsAny<TenantDefinition>(), request))
            .Returns(narrowedContext);
        _accessTokenService
            .Setup(s => s.CreateAccessTokenAsync(
                TestTenant.Matched, authSession, narrowedContext, request.ClientInfo, ExistingGrantId, null))
            .ReturnsAsync(CreateAccessToken(TimeSpan.FromMinutes(10), [apiScope]));
        _refreshTokenService
            .Setup(s => s.CreateRefreshTokenAsync(
                TestTenant.Matched, authSession, It.IsAny<AuthorizationContext>(), request.ClientInfo,
                existingRefreshToken, ExistingGrantId))
            .ReturnsAsync(CreateRefreshToken());
        _refreshTokenService
            .Setup(s => s.TrySpendAsync(TestTenant.Matched, existingRefreshToken, request.ClientInfo))
            .ReturnsAsync(true);
        _refreshTokenService
            .Setup(s => s.Rotates(TestTenant.Matched, existingRefreshToken, request.ClientInfo))
            .Returns(true);

        var result = await _processor.ProcessAsync(SingleIssuer.Tenant, request);

        Assert.True(result.TryGetSuccess(out var issued));
        Assert.NotNull(issued.RefreshToken);
        _refreshTokenService.Verify(
            s => s.CreateRefreshTokenAsync(
                TestTenant.Matched, authSession,
                It.Is<AuthorizationContext>(context => context.Scope.Contains(Scopes.OfflineAccess)),
                request.ClientInfo, existingRefreshToken, ExistingGrantId),
            Times.Once);
        _refreshTokenService.Verify(
            s => s.TrySpendAsync(TestTenant.Matched, existingRefreshToken, request.ClientInfo),
            Times.Once);
    }
}
