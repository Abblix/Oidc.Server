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
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Tokens.Validation;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Abblix.Utils;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Moq;
using Xunit;
using Abblix.Oidc.Server.Features.MultiTenancy;

namespace Abblix.Oidc.Server.UnitTests.Features.Tokens.Validation;

// The client is identified from the token being validated, so its profile applies in a second pass
// after the first validation.
public class ClientMayTightenItselfTests
{
    private const string ClientId = TestConstants.DefaultClientId;
    private static readonly string Issuer = TestConstants.DefaultIssuer.ToString();

    // No profile accepts a token dated a minute ahead; the empty profile does.
    private static readonly TimeSpan AheadOfEveryProfileButNone = TimeSpan.FromMinutes(1);

    private static readonly DateTimeOffset Now = new(2026, 1, 1, 12, 0, 0, TimeSpan.Zero);

    private static async Task<Result<ValidJsonWebToken, JwtValidationError>> Validate(
        ClientSecurityProfile? clientProfile,
        ClientSecurityProfile deploymentProfile,
        DateTimeOffset? issuedAt = null,
        DateTimeOffset? expiresAt = null,
        DateTimeOffset? notBefore = null,
        bool unreadableIssuedAt = false,
        ValidationOptions options = ValidationOptions.Default)
    {
        var token = new JsonWebToken
        {
            // An algorithm every profile admits, since what is under test is the clock window
            Header = { Algorithm = SigningAlgorithms.PS256 },
            Payload =
            {
                Issuer = ClientId,
                ClientId = ClientId,
                IssuedAt = issuedAt ?? Now,
                ExpiresAt = expiresAt ?? Now.AddHours(1),
                Audiences = [Issuer],
            },
        };

        if (notBefore.HasValue)
            token.Payload.NotBefore = notBefore.Value;

        if (unreadableIssuedAt)
            token.Payload.Json[JwtClaimTypes.IssuedAt] = 99999999999999;

        var clientInfo = new ClientInfo(ClientId) { SecurityProfile = clientProfile };

        var clientInfoProvider = new Mock<IClientInfoProvider>();
        clientInfoProvider.Setup(p => p.FindClientAsync(TestTenant.Matched, ClientId)).ReturnsAsync(clientInfo);

        var tokenValidator = new Mock<IJsonWebTokenValidator>();
        tokenValidator
            .Setup(v => v.ValidateAsync(It.IsAny<string>(), It.IsAny<ValidationParameters>()))
            .ReturnsAsync(token);

        var requestInfoProvider = new Mock<IRequestInfoProvider>();
        requestInfoProvider.Setup(p => p.RequestUri).Returns(new Uri(Issuer));

        var serviceKeys = new Mock<IAuthServiceKeysProvider>();
        serviceKeys
            .Setup(p => p.GetEncryptionKeys(TestTenant.Matched, It.IsAny<bool>()))
            .Returns(AsyncEnumerable.Empty<JsonWebKey>());

        var validator = new ClientJwtValidator(
            NullLogger<ClientJwtValidator>.Instance,
            requestInfoProvider.Object,
            new ProfiledJwtValidator(tokenValidator.Object),
            new Mock<IClientKeysProvider>().Object,
            serviceKeys.Object,
            new FakeTimeProvider(Now), Mock.Of<Abblix.Oidc.Server.Features.ClientInformation.IClientSecretEncryptor>());

        return await validator.ValidateAsync(
            new TestIssuer { Issuer = new Uri(Issuer), DefaultSecurityProfile = deploymentProfile }.ToTenant(),
            null, clientInfoProvider.Object, "header.payload.signature",
            TokenTypePolicy.CheckedByCaller,
            signingAlgorithms: null,
            options);
    }

    // FAPI 2.0 section 5.3.2.1 grants ten seconds.
    [Fact]
    public async Task AClientNamingFapi2_IsHeldToItUnderADeploymentNamingNothing()
    {
        var result = await Validate(
            clientProfile: ClientSecurityProfile.Fapi2,
            deploymentProfile: ClientSecurityProfile.None,
            issuedAt: Now + AheadOfEveryProfileButNone);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Contains("issued in the future", error.ErrorDescription, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task AClientNamingNothing_KeepsTheDeploymentsWindow()
    {
        var result = await Validate(
            clientProfile: null,
            deploymentProfile: ClientSecurityProfile.None,
            issuedAt: Now + AheadOfEveryProfileButNone);

        Assert.True(result.TryGetSuccess(out _));
    }

    [Fact]
    public async Task AClientNamingTheEmptyProfile_IsTreatedAsNamingNothing()
    {
        var result = await Validate(
            clientProfile: ClientSecurityProfile.None,
            deploymentProfile: ClientSecurityProfile.None,
            issuedAt: Now + AheadOfEveryProfileButNone);

        Assert.True(result.TryGetSuccess(out _));
    }

    [Fact]
    public async Task AClientNamingFapi2_KeepsATokenInsideItsOwnWindow()
    {
        var result = await Validate(
            clientProfile: ClientSecurityProfile.Fapi2,
            deploymentProfile: ClientSecurityProfile.None,
            issuedAt: Now.AddSeconds(5));

        Assert.True(result.TryGetSuccess(out _));
    }

    [Fact]
    public async Task AClientNamingFapi2_IsHeldToItsOwnExpiry()
    {
        var result = await Validate(
            clientProfile: ClientSecurityProfile.Fapi2,
            deploymentProfile: ClientSecurityProfile.None,
            expiresAt: Now.AddSeconds(-1));

        Assert.True(result.TryGetFailure(out var error));
        Assert.Contains("expired", error.ErrorDescription, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task AClientNamingNothing_KeepsTheDeploymentsExpiryTolerance()
    {
        var result = await Validate(
            clientProfile: null,
            deploymentProfile: ClientSecurityProfile.None,
            expiresAt: Now.AddSeconds(-1));

        Assert.True(result.TryGetSuccess(out _));
    }

    [Fact]
    public async Task AClientNamingFapi2_IsHeldToItsOwnWindowOnNotBefore()
    {
        var result = await Validate(
            clientProfile: ClientSecurityProfile.Fapi2,
            deploymentProfile: ClientSecurityProfile.None,
            notBefore: Now + AheadOfEveryProfileButNone);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Contains("not yet valid", error.ErrorDescription, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task AClientNamingNothing_KeepsTheDeploymentsWindowOnNotBefore()
    {
        var result = await Validate(
            clientProfile: null,
            deploymentProfile: ClientSecurityProfile.None,
            notBefore: Now + AheadOfEveryProfileButNone);

        Assert.True(result.TryGetSuccess(out _));
    }

    [Fact]
    public async Task AClientNamingFapi2_KeepsANotBeforeInsideItsOwnWindow()
    {
        var result = await Validate(
            clientProfile: ClientSecurityProfile.Fapi2,
            deploymentProfile: ClientSecurityProfile.None,
            notBefore: Now.AddSeconds(5));

        Assert.True(result.TryGetSuccess(out _));
    }

    // This token's iat is outside the DateTimeOffset range, so merely reading it throws.
    [Fact]
    public async Task ACallerNotAskingForLifetimeValidation_IsNotGivenIt()
    {
        var result = await Validate(
            clientProfile: ClientSecurityProfile.Fapi2,
            deploymentProfile: ClientSecurityProfile.None,
            unreadableIssuedAt: true,
            options: ValidationOptions.Default & ~ValidationOptions.ValidateLifetime);

        Assert.True(result.TryGetSuccess(out _));
    }

    // The validator underneath is the host's choice, so this pass cannot rely on it having read the claims.
    [Fact]
    public async Task ACallerAskingForLifetimeValidation_IsRefusedForAnUnreadableTimestamp()
    {
        var result = await Validate(
            clientProfile: ClientSecurityProfile.Fapi2,
            deploymentProfile: ClientSecurityProfile.None,
            unreadableIssuedAt: true);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(JwtError.InvalidToken, error.Error);
        Assert.Contains("iat", error.ErrorDescription, StringComparison.Ordinal);
    }
}
