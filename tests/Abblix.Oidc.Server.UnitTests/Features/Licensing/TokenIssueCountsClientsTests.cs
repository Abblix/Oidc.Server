// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Collections.Generic;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Issuer;
using Abblix.Oidc.Server.Features.Licensing;
using Abblix.Oidc.Server.Features.PairwiseIdentifiers;
using Abblix.Oidc.Server.Features.RandomGenerators;
using Abblix.Oidc.Server.Features.ResourceIndicators;
using Abblix.Oidc.Server.Features.Storages;
using Abblix.Oidc.Server.Features.Tokens;
using Abblix.Oidc.Server.Features.Tokens.Formatters;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Features.UserInfo;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.Licensing;

// A client is counted by the id its token names, not by the client settings the service is handed
[Collection(nameof(LicenseEnforcementTests))]
public sealed class TokenIssueCountsClientsTests : IDisposable
{
    private const string AccessToken = "access";
    private const string IdentityToken = "identity";
    private const string RefreshToken = "refresh";

    public TokenIssueCountsClientsTests()
    {
        TestLicense.ClearChecker();
        LicenseChecker.AddLicense(new License
        {
            ClientLimit = 2,
            IssuerLimit = 1,
            NotBefore = new DateTimeOffset(2000, 1, 1, 0, 0, 0, TimeSpan.Zero),
            ExpiresAt = new DateTimeOffset(2100, 1, 1, 0, 0, 0, TimeSpan.Zero),
        });
    }

    public void Dispose() => TestLicense.ResetChecker();

    [Theory]
    [InlineData(AccessToken)]
    [InlineData(IdentityToken)]
    [InlineData(RefreshToken)]
    public async Task A_client_past_the_margin_is_refused_its_token(string kind)
    {
        var issue = Issuer(kind);
        for (var index = 0; index < 3; index++)
            await issue($"client-{index}");

        await Assert.ThrowsAsync<InvalidOperationException>(() => issue("newcomer"));

        // A client counted already goes on being served
        await issue("client-0");
    }

    [Theory]
    [InlineData(AccessToken)]
    [InlineData(IdentityToken)]
    [InlineData(RefreshToken)]
    public async Task An_issuer_past_the_limit_issues_no_token(string kind)
    {
        LicenseChecker.CheckIssuer("https://licensed.example.com");

        await Assert.ThrowsAsync<InvalidOperationException>(() => Issuer(kind)("client-0"));
    }

    private static Func<string, Task> Issuer(string kind)
    {
        var client = new ClientInfo("settings");
        var options = Options.Create(new OidcOptions());
        var clock = new FakeTimeProvider(new DateTimeOffset(2024, 1, 15, 12, 0, 0, TimeSpan.Zero));
        var issuers = Mock.Of<IIssuerProvider>(provider => provider.GetIssuer() == TestLicense.Issuer);
        var tokenIds = Mock.Of<ITokenIdGenerator>(generator => generator.GenerateTokenId() == "jti");
        var serviceFormatter = new Mock<IAuthServiceJwtFormatter> { DefaultValue = DefaultValue.Mock };
        serviceFormatter.SetReturnsDefault(Task.FromResult("token"));
        var session = new AuthSession("subject", "session", clock.GetUtcNow(), "local");
        static AuthorizationContext Context(string clientId) => new(clientId, [Scopes.OpenId], null);

        switch (kind)
        {
            case AccessToken:
                var access = new AccessTokenService(
                    issuers,
                    clock,
                    tokenIds,
                    serviceFormatter.Object,
                    new SubjectTypeConverter(),
                    options,
                    Mock.Of<IAudienceKeyResolver>(),
                    new ServiceCollection().BuildServiceProvider().GetRequiredService<IServiceScopeFactory>());
                return clientId => access.CreateAccessTokenAsync(session, Context(clientId), client);

            case IdentityToken:
                var clientFormatter = new Mock<IClientJwtFormatter>();
                clientFormatter.SetReturnsDefault(Task.FromResult("token"));
                var claims = new Mock<IUserClaimsProvider>();
                claims.SetReturnsDefault(Task.FromResult<JsonObject?>(new JsonObject()));
                var identity = new IdentityTokenService(
                    issuers, clock, clientFormatter.Object, claims.Object, options);
                return clientId => identity.CreateIdentityTokenAsync(
                    session, Context(clientId), client, false, null, null);

            case RefreshToken:
                var refresh = new RefreshTokenService(
                    issuers,
                    clock,
                    tokenIds,
                    Mock.Of<IGrantIdGenerator>(generator => generator.GenerateGrantId() == "grant"),
                    serviceFormatter.Object,
                    Mock.Of<ITokenRegistry>(),
                    new SubjectTypeConverter(),
                    options);
                return clientId => refresh.CreateRefreshTokenAsync(session, Context(clientId), client, null);

            default:
                throw new ArgumentOutOfRangeException(nameof(kind), kind, "No such token in this test.");
        }
    }
}
