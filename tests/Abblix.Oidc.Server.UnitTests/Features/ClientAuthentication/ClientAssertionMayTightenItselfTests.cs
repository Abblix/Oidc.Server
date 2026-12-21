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
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Abblix.Utils;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Moq;
using System.Linq;
using Xunit;
using Abblix.Oidc.Server.Common;

namespace Abblix.Oidc.Server.UnitTests.Features.ClientAuthentication;

// A client naming a FAPI profile is given a PS256 assertion: no FAPI profile admits an HS algorithm, and the
// validator is a stub verifying no signature, so the time windows alone decide
public class ClientAssertionMayTightenItselfTests
{
    private const string ClientId = "tightening_client";
    private static readonly string Issuer = TestConstants.DefaultIssuer.ToString();
    private const string JwtAssertion = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.test.signature";

    // A header naming RS256, so the assertion is one private_key_jwt reads
    private const string PrivateKeyAssertion = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.test.signature";

    private static readonly DateTimeOffset Now = new(2026, 1, 1, 12, 0, 0, TimeSpan.Zero);

    private static readonly TimeSpan BeyondEveryProfileButNone = TimeSpan.FromMinutes(1);

    private readonly Mock<IJsonWebTokenValidator> tokenValidator = new(MockBehavior.Strict);
    private readonly Mock<IClientInfoProvider> clientInfoProvider = new(MockBehavior.Strict);
    private readonly Mock<IReplayCache> replayCache = new(MockBehavior.Strict);

    // FAPI 2.0 section 5.3.2.1 bounds a future iat or nbf in seconds, where the deployment would grant minutes
    [Fact]
    public async Task AClientNamingFapi2_IsHeldToItsOwnForwardWindow()
    {
        var result = await Authenticate(
            ClientSecurityProfile.Fapi2,
            issuedAt: Now + BeyondEveryProfileButNone,
            algorithm: SigningAlgorithms.PS256);

        Assert.False((result).TryGetSuccess(out _));

        // Refused before the jti is reserved: this path never gives a reservation back, so a rejected assertion
        // would burn it and refuse the client's next attempt with it for the wrong reason
        replayCache.Verify(
            r => r.TryReserveAsync(It.IsAny<string>(), It.IsAny<DateTimeOffset>()),
            Times.Never);
    }

    [Fact]
    public async Task AClientNamingNothing_KeepsTheDeploymentsForwardWindow()
    {
        var result = await Authenticate(
            clientProfile: null,
            issuedAt: Now + BeyondEveryProfileButNone);

        Assert.True((result).TryGetSuccess(out _));
    }

    [Fact]
    public async Task UnderATenantNamingFapi2_AClientNamingNothingIsHeldToIt()
    {
        var result = await AuthenticateWithPrivateKey(
            issuedAt: Now + BeyondEveryProfileButNone,
            tenantProfile: ClientSecurityProfile.Fapi2);

        Assert.False((result).TryGetSuccess(out _));
    }

    [Fact]
    public async Task UnderATenantNamingFapi2_AClientNamingNothingKeepsItsWindow()
    {
        var result = await AuthenticateWithPrivateKey(
            issuedAt: Now.AddSeconds(5),
            tenantProfile: ClientSecurityProfile.Fapi2);

        Assert.True((result).TryGetSuccess(out _));
    }

    [Fact]
    public async Task AClientNamingFapi2_IsHeldToItsOwnExpiry()
    {
        var result = await Authenticate(
            ClientSecurityProfile.Fapi2,
            expiresAt: Now.AddSeconds(-1),
            algorithm: SigningAlgorithms.PS256);

        Assert.False((result).TryGetSuccess(out _));
    }

    [Fact]
    public async Task AClientNamingNothing_KeepsTheDeploymentsExpiryTolerance()
    {
        var result = await Authenticate(
            clientProfile: null,
            expiresAt: Now.AddSeconds(-1));

        Assert.True((result).TryGetSuccess(out _));
    }

    [Fact]
    public async Task AClientNamingFapi2_IsHeldToItsOwnWindowOnNotBefore()
    {
        var result = await Authenticate(
            ClientSecurityProfile.Fapi2,
            notBefore: Now + BeyondEveryProfileButNone,
            algorithm: SigningAlgorithms.PS256);

        Assert.False((result).TryGetSuccess(out _));
    }

    [Fact]
    public async Task AClientNamingNothing_KeepsTheDeploymentsWindowOnNotBefore()
    {
        var result = await Authenticate(
            clientProfile: null,
            notBefore: Now + BeyondEveryProfileButNone);

        Assert.True((result).TryGetSuccess(out _));
    }

    [Fact]
    public async Task AClientNamingTheEmptyProfile_IsTreatedAsNamingNothing()
    {
        var result = await Authenticate(
            ClientSecurityProfile.None,
            issuedAt: Now + BeyondEveryProfileButNone);

        Assert.True((result).TryGetSuccess(out _));
    }

    [Fact]
    public async Task AClientNamingFapi2_KeepsAnAssertionInsideItsOwnWindow()
    {
        var result = await Authenticate(
            ClientSecurityProfile.Fapi2,
            issuedAt: Now.AddSeconds(5),
            algorithm: SigningAlgorithms.PS256);

        Assert.True((result).TryGetSuccess(out _));
    }

    [Fact]
    public async Task AClientNamingFapi2_KeepsANotBeforeInsideItsOwnWindow()
    {
        var result = await Authenticate(
            ClientSecurityProfile.Fapi2,
            notBefore: Now.AddSeconds(5),
            algorithm: SigningAlgorithms.PS256);

        Assert.True((result).TryGetSuccess(out _));
    }

    private async Task<Result<ClientInfo, OidcError>> Authenticate(
        ClientSecurityProfile? clientProfile,
        DateTimeOffset? issuedAt = null,
        DateTimeOffset? expiresAt = null,
        DateTimeOffset? notBefore = null,
        string algorithm = SigningAlgorithms.HS256)
    {
        var clientInfo = new ClientInfo(ClientId)
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretJwt,
            SecurityProfile = clientProfile,
        };

        clientInfoProvider
            .Setup(p => p.FindClientAsync(TestTenant.Matched, ClientId))
            .ReturnsAsync(clientInfo);

        var token = CreateAssertion(
            issuedAt,
            expiresAt,
            notBefore,
            algorithm);

        // Mimics the real validator, which resolves the signing keys before it checks the issuer: resolving the
        // keys is what finds the client and records it in the validation context
        tokenValidator
            .Setup(v => v.ValidateAsync(JwtAssertion, It.IsAny<ValidationParameters>()))
            .Returns(new Func<string, ValidationParameters, Task<Result<JsonWebToken, JwtValidationError>>>(
                async (_, parameters) =>
                {
                    if (parameters.ResolveIssuerSigningKeys != null)
                        await parameters.ResolveIssuerSigningKeys(ClientId).ToArrayAsync();

                    if (parameters.ValidateIssuer != null)
                        await parameters.ValidateIssuer(ClientId);

                    return token;
                }));

        replayCache
            .Setup(r => r.TryReserveAsync(It.IsAny<string>(), It.IsAny<DateTimeOffset>()))
            .ReturnsAsync(true);

        var authenticator = new ClientSecretJwtAuthenticator(
            Mock.Of<ILogger<ClientSecretJwtAuthenticator>>(),
            new FakeTimeProvider(Now),
            replayCache.Object,
            ClientSecretJwtServices.With(new ProfiledJwtValidator(tokenValidator.Object), new FakeTimeProvider(Now)),
            DefaultOidcOptions.Monitor());

        var tenant = new TestIssuer { Issuer = new Uri(Issuer) }.ToTenant();
        return await authenticator.TryAuthenticateClientAsync(tenant, new ClientRequest
        {
            ClientAssertionType = ClientAssertionTypes.JwtBearer,
            ClientAssertion = JwtAssertion,
        }, clientInfoProvider.Object);
    }

    // The client JWT validator is a stub applying no window, so only the authenticator's own pass judges it
    private async Task<Result<ClientInfo, OidcError>> AuthenticateWithPrivateKey(
        DateTimeOffset issuedAt,
        ClientSecurityProfile tenantProfile)
    {
        var clientInfo = new ClientInfo(ClientId) { TokenEndpointAuthMethod = ClientAuthenticationMethods.PrivateKeyJwt };
        var token = CreateAssertion(issuedAt, expiresAt: null, notBefore: null, SigningAlgorithms.PS256);

        var clientJwtValidator = new Mock<IClientJwtValidator>(MockBehavior.Strict);
        clientJwtValidator
            .Setup(v => v.ValidateAsync(
                It.IsAny<TenantDefinition>(),
                null,
                It.IsAny<IClientInfoProvider>(),
                PrivateKeyAssertion,
                It.IsAny<TokenTypePolicy>(),
                It.IsAny<System.Collections.Generic.IReadOnlySet<string>?>(),
                It.IsAny<ValidationOptions>()))
            .ReturnsAsync(new ValidJsonWebToken(token, clientInfo));

        replayCache
            .Setup(r => r.TryReserveAsync(It.IsAny<string>(), It.IsAny<DateTimeOffset>()))
            .ReturnsAsync(true);

        var services = new ServiceCollection()
            .AddSingleton(clientJwtValidator.Object)
            .AddSingleton(Mock.Of<IJsonWebTokenValidator>(
                validator => validator.SigningAlgorithmsSupported == new[] { SigningAlgorithms.PS256 }))
            .BuildServiceProvider();
        var authenticator = new PrivateKeyJwtAuthenticator(
            Mock.Of<ILogger<PrivateKeyJwtAuthenticator>>(),
            replayCache.Object,
            services,
            new FakeTimeProvider(Now),
            DefaultOidcOptions.Monitor());

        var tenant = new TestIssuer { Issuer = new Uri(Issuer), DefaultSecurityProfile = tenantProfile }.ToTenant();
        return await authenticator.TryAuthenticateClientAsync(tenant, new ClientRequest
        {
            ClientAssertionType = ClientAssertionTypes.JwtBearer,
            ClientAssertion = PrivateKeyAssertion,
        }, clientInfoProvider.Object);
    }

    private static JsonWebToken CreateAssertion(
        DateTimeOffset? issuedAt,
        DateTimeOffset? expiresAt,
        DateTimeOffset? notBefore,
        string algorithm = SigningAlgorithms.HS256)
    {
        var token = new JsonWebToken
        {
            Header = new JsonWebTokenHeader(new JsonObject
            {
                [JwtClaimTypes.Algorithm] = algorithm,
                [JwtClaimTypes.Type] = "JWT",
            }),
            Payload = new JsonWebTokenPayload(new JsonObject
            {
                [JwtClaimTypes.Issuer] = ClientId,
                [JwtClaimTypes.Subject] = ClientId,
                [JwtClaimTypes.JwtId] = "assertion-identifier",
            }),
        };

        token.Payload.IssuedAt = issuedAt ?? Now;
        token.Payload.ExpiresAt = expiresAt ?? Now.AddHours(1);
        if (notBefore.HasValue)
            token.Payload.NotBefore = notBefore.Value;

        token.Payload.Audiences = [Issuer];
        return token;
    }
}
