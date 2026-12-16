// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.Features.Tokens.Validation;
using Microsoft.Extensions.DependencyInjection;
using System;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Jwt.ReplayPrevention;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Features.ClientAuthentication;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Abblix.Utils;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Moq;
using Xunit;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Common;

namespace Abblix.Oidc.Server.UnitTests.Features.ClientAuthentication;

// The authenticator reads the timestamps itself, after a validator a host may override without lifetime checks,
// so an unreadable one must be a refusal rather than an exception out of the token endpoint
public class UnreadableAssertionTimestampTests
{
    private const string ClientId = "client_with_an_unreadable_date";
    private static readonly string Issuer = TestConstants.DefaultIssuer.ToString();
    private const string JwtAssertion = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.test.signature";
    private static readonly DateTimeOffset Now = new(2026, 1, 1, 12, 0, 0, TimeSpan.Zero);

    private static readonly TenantDefinition Tenant =
        new TestIssuer { Issuer = new Uri(Issuer), DefaultSecurityProfile = ClientSecurityProfile.None }.ToTenant();

    [Theory]
    [InlineData(JwtClaimTypes.ExpiresAt)]
    [InlineData(JwtClaimTypes.IssuedAt)]
    [InlineData(JwtClaimTypes.NotBefore)]
    public async Task AnAssertionWithATimestampOutsideTheRepresentableRange_IsRefused(string claim)
    {
        var (authenticator, replayCache, clients) = Build(payload => payload[claim] = 99999999999999);

        var result = await authenticator.TryAuthenticateClientAsync(Tenant, new ClientRequest
        {
            ClientAssertionType = ClientAssertionTypes.JwtBearer,
            ClientAssertion = JwtAssertion,
        }, clients);

        Assert.False(result.TryGetSuccess(out _));

        // Refused before anything irreversible: the identifier of an assertion that could not even
        // be read is not spent.
        replayCache.Verify(
            r => r.TryReserveAsync(It.IsAny<string>(), It.IsAny<DateTimeOffset>()),
            Times.Never);
    }

    [Fact]
    public async Task AnAssertionWithReadableTimestamps_Authenticates()
    {
        var (authenticator, _, clients) = Build(_ => { });

        var result = await authenticator.TryAuthenticateClientAsync(Tenant, new ClientRequest
        {
            ClientAssertionType = ClientAssertionTypes.JwtBearer,
            ClientAssertion = JwtAssertion,
        }, clients);

        Assert.True(result.TryGetSuccess(out _));
    }

    private static (ClientSecretJwtAuthenticator, Mock<IReplayCache>, IClientInfoProvider) Build(Action<JsonObject> corrupt)
    {
        var token = new JsonWebToken
        {
            Header = new JsonWebTokenHeader(new JsonObject
            {
                [JwtClaimTypes.Algorithm] = "HS256",
                [JwtClaimTypes.Type] = "JWT",
            }),
            Payload = new JsonWebTokenPayload(new JsonObject
            {
                [JwtClaimTypes.Issuer] = ClientId,
                [JwtClaimTypes.Subject] = ClientId,
                [JwtClaimTypes.JwtId] = "assertion-identifier",
            }),
        };

        token.Payload.IssuedAt = Now;
        token.Payload.ExpiresAt = Now.AddHours(1);
        token.Payload.Audiences = [Issuer];
        corrupt(token.Payload.Json);

        var clientInfo = new ClientInfo(ClientId)
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretJwt,
        };

        var clientInfoProvider = new Mock<IClientInfoProvider>(MockBehavior.Strict);
        clientInfoProvider.Setup(p => p.FindClientAsync(TestTenant.Matched, ClientId)).ReturnsAsync(clientInfo);

        // Hands the token back without reading a single claim of it, which is what leaves the
        // timestamps to be met first by the authenticator.
        var tokenValidator = new Mock<IJsonWebTokenValidator>(MockBehavior.Strict);
        tokenValidator
            .Setup(v => v.ValidateAsync(JwtAssertion, It.IsAny<ValidationParameters>()))
            .Returns(new Func<string, ValidationParameters, Task<Result<JsonWebToken, JwtValidationError>>>(
                async (_, parameters) =>
                {
                    if (parameters.ValidateIssuer != null)
                        await parameters.ValidateIssuer(ClientId);

                    return token;
                }));

        var replayCache = new Mock<IReplayCache>(MockBehavior.Strict);
        replayCache
            .Setup(r => r.TryReserveAsync(It.IsAny<string>(), It.IsAny<DateTimeOffset>()))
            .ReturnsAsync(true);

        var authenticator = new ClientSecretJwtAuthenticator(
            Mock.Of<ILogger<ClientSecretJwtAuthenticator>>(),
            new FakeTimeProvider(Now),
            replayCache.Object,
            ClientSecretJwtServices.With(new ProfiledJwtValidator(tokenValidator.Object), new FakeTimeProvider(Now)),
            DefaultOidcOptions.Monitor());

        return (authenticator, replayCache, clientInfoProvider.Object);
    }
}
