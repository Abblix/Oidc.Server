// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.PairwiseIdentifiers;
using Abblix.Oidc.Server.Features.Storages;
using Abblix.Oidc.Server.Features.Tokens.Revocation;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Abblix.Utils;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Moq;
using Xunit;
using Abblix.Oidc.Server.Features.MultiTenancy;

namespace Abblix.Oidc.Server.UnitTests.Features.Tokens.Revocation;

// The check's switch has no default arm, since acceptance is right for an unrecorded token, so a
// status added later would be accepted in silence.
public class TokenStatusCoverageTests
{
    private static readonly Dictionary<JsonWebTokenStatus, JwtError?> Outcomes = new()
    {
        [JsonWebTokenStatus.Unknown] = null,
        [JsonWebTokenStatus.Used] = JwtError.TokenAlreadyUsed,
        [JsonWebTokenStatus.Revoked] = JwtError.TokenRevoked,
    };

    public static TheoryData<JsonWebTokenStatus> AllStatuses()
    {
        var data = new TheoryData<JsonWebTokenStatus>();
        foreach (var status in Enum.GetValues<JsonWebTokenStatus>())
            data.Add(status);

        return data;
    }

    [Fact]
    public void EveryStatus_HasADecidedOutcome()
    {
        var undecided = Enum.GetValues<JsonWebTokenStatus>()
            .Where(status => !Outcomes.ContainsKey(status))
            .ToArray();

        Assert.True(
            undecided.Length == 0,
            $"{nameof(TokenStatusCheck)} does not decide {string.Join(", ", undecided)}. Add the case to its "
            + $"switch and the outcome to {nameof(Outcomes)}, saying whether such a token is accepted or refused.");
    }

    [Theory]
    [MemberData(nameof(AllStatuses))]
    public async Task AStatus_ProducesTheOutcomeItIsListedWith(JsonWebTokenStatus status)
    {
        Assert.True(
            Outcomes.TryGetValue(status, out var expected),
            $"No outcome is listed for {status}, so this theory cannot say what the check owes it.");

        const string jwtId = "jti_1";

        var registry = new Mock<ITokenRegistry>(MockBehavior.Strict);
        registry.Setup(r => r.GetStatusAsync(TestTenant.Matched, jwtId)).ReturnsAsync(status);

        var cutoffs = new Mock<IRevocationCutoffRegistry>(MockBehavior.Strict);
        cutoffs
            .Setup(c => c.GetCutoffAsync(
                TestTenant.Matched, It.IsAny<RevocationScope>(), It.IsAny<string>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync((DateTimeOffset?)null);

        var clients = new Mock<IClientInfoProvider>(MockBehavior.Strict);
        clients
            .Setup(p => p.FindClientAsync(TestTenant.Matched, It.IsAny<string>()))
            .ReturnsAsync(new ClientInfo("client_1") { SubjectType = SubjectTypes.Public });

        var token = new JsonWebToken
        {
            Payload =
            {
                JwtId = jwtId,
                Issuer = TestConstants.DefaultIssuer.OriginalString,
                Subject = "user_1",
                IssuedAt = new DateTimeOffset(2024, 1, 15, 11, 0, 0, TimeSpan.Zero),
                ExpiresAt = new DateTimeOffset(2024, 1, 15, 12, 0, 0, TimeSpan.Zero),
            }
        };
        var check = new TokenStatusCheck(
            registry.Object,
            new RevocationCutoffChecker(
                NullLogger<RevocationCutoffChecker>.Instance,
                cutoffs.Object,
                Options.Create(new OidcOptions()),
                new FixedSubjectTypeConverter(new SubjectTypeConverter())),
            new GrantRevocation(registry.Object),
            new RegistrationAccessTokenBinding(Mock.Of<IClientInfoManager>()));

        var result = await check.CheckAsync(SingleIssuer.Tenant, clients.Object, token, ValidationOptions.Default);

        if (expected is null)
        {
            Assert.True(result.TryGetSuccess(out _));
        }
        else
        {
            Assert.True(result.TryGetFailure(out var error));
            Assert.Equal(expected, error.Error);
        }
    }
}
