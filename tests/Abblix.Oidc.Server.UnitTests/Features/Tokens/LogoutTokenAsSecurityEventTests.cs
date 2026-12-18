// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.LogoutNotification;
using Abblix.Oidc.Server.Features.PairwiseIdentifiers;
using Abblix.Oidc.Server.Features.RandomGenerators;
using Abblix.Oidc.Server.Features.Tokens;
using Abblix.Oidc.Server.Features.Tokens.Formatters;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Abblix.SecurityEvents;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Time.Testing;
using Moq;
using Xunit;
using Abblix.Oidc.Server.Features.MultiTenancy;

namespace Abblix.Oidc.Server.UnitTests.Features.Tokens;

public class LogoutTokenAsSecurityEventTests
{
    private const string ClientId = TestConstants.DefaultClientId;
    private const string SubjectId = "user_456";
    private const string SessionId = "session_789";
    private static readonly string Issuer = TestConstants.DefaultIssuer.OriginalString;
    private const string JwtId = "jwt-id-1";
    private const string BackChannelLogoutEventType = LogoutTokenEvents.BackChannelLogout;

    private static readonly DateTimeOffset IssuedAt = new(2024, 1, 15, 12, 0, 0, TimeSpan.Zero);
    private static readonly TimeSpan LogoutTokenExpiresIn = TimeSpan.FromMinutes(5);

    private static async Task<JsonWebToken> ServiceProducedLogoutToken()
    {
        var subjectTypeConverter = new Mock<ISubjectTypeConverter>(MockBehavior.Strict);
        var jwtFormatter = new Mock<IClientJwtFormatter>(MockBehavior.Strict);
        var tokenIdGenerator = new Mock<ITokenIdGenerator>(MockBehavior.Strict);

        tokenIdGenerator.Setup(generator => generator.GenerateTokenId()).Returns(JwtId);

        var clientInfo = new ClientInfo(ClientId)
        {
            BackChannelLogout = new BackChannelLogoutOptions(
                new Uri("https://client.example.com/logout"),
                RequiresSessionId: true)
            {
                LogoutTokenExpiresIn = LogoutTokenExpiresIn,
            },
            ClientSecrets = [],
        };
        var logoutContext = new LogoutContext(SessionId, SubjectId, Issuer);

        subjectTypeConverter
            .Setup(converter => converter.Convert(TestTenant.Matched, SubjectId, clientInfo))
            .Returns(SubjectId);

        JsonWebToken? produced = null;
        jwtFormatter
            .Setup(formatter => formatter.FormatAsync(
                TestTenant.Matched,
                It.IsAny<JsonWebToken>(), clientInfo, It.IsAny<ClientJwtEncryption>()))
            .Callback<TenantDefinition, JsonWebToken, ClientInfo, ClientJwtEncryption>((_, token, _, _) => produced = token)
            .ReturnsAsync("encoded.logout.token");

        var service = new LogoutTokenService(
            Mock.Of<ILogger<LogoutTokenService>>(),
            new FakeTimeProvider(IssuedAt),
            subjectTypeConverter.Object,
            jwtFormatter.Object,
            tokenIdGenerator.Object);

        await service.CreateLogoutTokenAsync(SingleIssuer.Tenant, clientInfo, logoutContext);

        Assert.NotNull(produced);
        return produced;
    }

    private static SecurityEventToken BuilderProducedLogoutToken()
    {
        var built = new SecurityEventTokenBuilder(new FakeTimeProvider(IssuedAt))
            .WithIssuer(Issuer)
            .WithAudience(ClientId)
            .WithJwtId(JwtId)
            .WithSubject(SubjectId)
            .WithClaim(IanaClaimTypes.Sid, SessionId)
            .WithEvent(BackChannelLogoutEventType)
            .Build();

        // The builder refuses these by design: Back-Channel Logout section 2.4 registers "logout+jwt" and
        // requires exp, against the advice of RFC 8417 section 2.2.
        built.Token.Header.Type = JsonWebTokenTypes.LogoutToken;
        built.Token.Payload.NotBefore = IssuedAt;
        built.Token.Payload.ExpiresAt = IssuedAt + LogoutTokenExpiresIn;

        return built;
    }

    [Fact]
    public async Task BuilderRebuildsTheServiceLogoutToken_ClaimForClaim()
    {
        var serviceToken = await ServiceProducedLogoutToken();
        var builderToken = BuilderProducedLogoutToken();

        Assert.Equal(serviceToken.Header.Type, builderToken.Token.Header.Type);
        Assert.True(
            JsonNode.DeepEquals(serviceToken.Payload.Json, builderToken.Token.Payload.Json),
            "Logout token claims differ. "
            + $"Service: {serviceToken.Payload.Json.ToJsonString()} "
            + $"Builder: {builderToken.Token.Payload.Json.ToJsonString()}");
    }

    [Fact]
    public async Task TheServiceLogoutToken_ReadsBack_ThroughTheTypedModel()
    {
        var token = new SecurityEventToken(await ServiceProducedLogoutToken());

        Assert.Equal(Issuer, token.Issuer);
        Assert.Equal(JwtId, token.JwtId);
        Assert.Equal(SubjectId, token.Subject);
        Assert.Equal(IssuedAt, token.IssuedAt);
        Assert.Equal(ClientId, Assert.Single(token.Audiences));

        var events = token.Events;
        Assert.NotNull(events);
        Assert.True(events.TryGetPayload(BackChannelLogoutEventType, out var payload));
        Assert.Empty(payload);
    }
}
