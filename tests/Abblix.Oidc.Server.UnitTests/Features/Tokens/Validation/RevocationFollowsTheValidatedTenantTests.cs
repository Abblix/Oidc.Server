// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using System;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.Storages;
using Abblix.Oidc.Server.Features.Tokens.Revocation;
using Abblix.Oidc.Server.Features.Tokens.Validation;
using Abblix.Utils;
using Moq;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.Tokens.Validation;

public class RevocationFollowsTheValidatedTenantTests
{
    private const string JwtId = "jti-1";
    private const string GrantId = "grant-1";

    // The tenant every token here is validated for is the one the run serves, so the license counts it once
    private static readonly TenantDefinition Validated = SingleIssuer.Tenant;
    private static readonly TenantDefinition Other = new() { Id = "other", Issuer = new Uri("https://auth.example.com/other") };

    public enum Recorded
    {
        TokenRevoked,
        TokenUsed,
        GrantRevoked,
        CutOff,
    }

    [Theory]
    [InlineData(Recorded.TokenRevoked, true)]
    [InlineData(Recorded.TokenRevoked, false)]
    [InlineData(Recorded.TokenUsed, true)]
    [InlineData(Recorded.TokenUsed, false)]
    [InlineData(Recorded.GrantRevoked, true)]
    [InlineData(Recorded.GrantRevoked, false)]
    [InlineData(Recorded.CutOff, true)]
    [InlineData(Recorded.CutOff, false)]
    public async Task ATokenRecordedAtItsTenant_IsRefused(Recorded recorded, bool servedAtItsTenant)
    {
        var result = await ValidateAsync(recordedAt: Validated, recorded, servedAt: servedAtItsTenant ? Validated : Other);

        Assert.True(result.TryGetFailure(out var error));
        Assert.Equal(RefusalOf(recorded), error.Error);
    }

    [Theory]
    [InlineData(Recorded.TokenRevoked)]
    [InlineData(Recorded.TokenUsed)]
    [InlineData(Recorded.GrantRevoked)]
    [InlineData(Recorded.CutOff)]
    public async Task ATokenRecordedOnlyAtTheServedTenant_IsAccepted(Recorded recorded)
    {
        var result = await ValidateAsync(recordedAt: Other, recorded, servedAt: Other);

        Assert.True(result.TryGetSuccess(out _));
    }

    private static JwtError RefusalOf(Recorded recorded) => recorded switch
    {
        Recorded.TokenRevoked or Recorded.GrantRevoked or Recorded.CutOff => JwtError.TokenRevoked,
        Recorded.TokenUsed => JwtError.TokenAlreadyUsed,
        _ => throw new ArgumentOutOfRangeException(nameof(recorded), recorded, "A record without an expected refusal."),
    };

    private static async Task<Result<JsonWebToken, JwtValidationError>> ValidateAsync(
        TenantDefinition recordedAt,
        Recorded recorded,
        TenantDefinition servedAt)
    {
        var token = new JsonWebToken
        {
            Header = { Algorithm = SigningAlgorithms.RS256 },
            Payload =
            {
                JwtId = JwtId,
                GrantId = GrantId,
                Issuer = Validated.Issuer.OriginalString,
                Subject = "alice",
                ExpiresAt = new DateTimeOffset(2030, 1, 1, 0, 0, 0, TimeSpan.Zero),
            },
        };

        var inner = new Mock<IJsonWebTokenValidator>();
        inner.Setup(v => v.ValidateAsync(It.IsAny<string>(), It.IsAny<ValidationParameters>()))
            .Returns(new Func<string, ValidationParameters, Task<Result<JsonWebToken, JwtValidationError>>>(
                async (_, parameters) =>
                {
                    if (parameters.ValidateIssuer != null)
                        await parameters.ValidateIssuer(token.Payload.Issuer);

                    return token;
                }));

        var registry = new Mock<ITokenRegistry>();
        registry.Setup(r => r.GetStatusAsync(It.IsAny<TenantDefinition>(), It.IsAny<string>()))
            .ReturnsAsync((TenantDefinition tenant, string id) => StatusOf(tenant, id));

        var cutoffs = new Mock<IRevocationCutoffChecker>();
        cutoffs.Setup(c => c.CheckAsync(It.IsAny<TenantDefinition>(), It.IsAny<IClientInfoProvider>(), It.IsAny<JsonWebTokenPayload>()))
            .ReturnsAsync((TenantDefinition tenant, IClientInfoProvider _, JsonWebTokenPayload _) =>
                recorded == Recorded.CutOff && tenant.Id == recordedAt.Id
                    ? new JwtValidationError(JwtError.TokenRevoked, "Cut off")
                    : null);

        IAuthServiceJwtValidator validator = new AuthServiceJwtValidator(
            new ProfiledJwtValidator(inner.Object),
            SingleIssuer.LicensedCatalog,
            Mock.Of<IAuthServiceKeysProvider>(),
            new TokenStatusCheck(
                registry.Object,
                cutoffs.Object,
                new GrantRevocation(registry.Object),
                new RegistrationAccessTokenBinding(Mock.Of<IClientInfoManager>())),
            TestOidcOptions.Defaults());

        // The request served at a tenant, as tenant resolution leaves it, around the validation
        using var request = TenantScope.Enter(servedAt);
        return await validator.ValidateAsync(Validated, null, Mock.Of<IClientInfoProvider>(), "jwt", TokenTypePolicy.CheckedByCaller);

        JsonWebTokenStatus StatusOf(TenantDefinition tenant, string id)
        {
            if (tenant.Id != recordedAt.Id)
                return JsonWebTokenStatus.Unknown;

            return (recorded, id) switch
            {
                (Recorded.TokenRevoked, JwtId) => JsonWebTokenStatus.Revoked,
                (Recorded.TokenUsed, JwtId) => JsonWebTokenStatus.Used,
                (Recorded.GrantRevoked, GrantId) => JsonWebTokenStatus.Revoked,
                _ => JsonWebTokenStatus.Unknown,
            };
        }
    }
}
