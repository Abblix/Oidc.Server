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
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.PairwiseIdentifiers;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Features.UserInfo;
using Abblix.Oidc.Server.Model;
using Microsoft.Extensions.Logging.Abstractions;
using Moq;
using Xunit;
using Abblix.Oidc.Server.Features.MultiTenancy;

namespace Abblix.Oidc.Server.UnitTests.Features.UserInfo;

// OIDC Core section 5.5.1: the server "MUST NOT generate an error when Claims are not returned", essential or
// voluntary, so essential is never read here
public class UserClaimsProviderTests
{
    private const string ClientId = "test_client_123";
    private const string SessionSubject = "user_456";
    private const string ClientFacingSubject = "pseudonym-for-this-client";

    private readonly Mock<IUserInfoProvider> _userInfoProvider = new(MockBehavior.Strict);
    private readonly UserClaimsProvider _provider;

    public UserClaimsProviderTests()
    {
        var scopeClaimsProvider = new Mock<IScopeClaimsProvider>(MockBehavior.Strict);
        scopeClaimsProvider
            .Setup(p => p.GetRequestedClaims(TestTenant.Matched, It.IsAny<IEnumerable<string>>(), It.IsAny<IEnumerable<string>?>()))
            .Returns<TenantDefinition, IEnumerable<string>, IEnumerable<string>?>((_, _, requested) => requested ?? []);

        // A converter that answers something other than the session's subject, so the row asserting the subject
        // proves the converter was consulted rather than passing on a value production could have copied.
        var subjectTypeConverter = new Mock<ISubjectTypeConverter>(MockBehavior.Strict);
        subjectTypeConverter
            .Setup(c => c.Convert(TestTenant.Matched, SessionSubject, It.IsAny<ClientInfo>()))
            .Returns(ClientFacingSubject);

        _provider = new UserClaimsProvider(
            NullLogger<UserClaimsProvider>.Instance,
            _userInfoProvider.Object,
            scopeClaimsProvider.Object,
            subjectTypeConverter.Object);
    }

    // The names of the section 5.5 example: no provider returns auth_time, the ID token writes it from the session
    [Theory]
    [InlineData(IanaClaimTypes.Email, true)]
    [InlineData(IanaClaimTypes.Email, false)]
    [InlineData(IanaClaimTypes.Email, null)]
    [InlineData(IanaClaimTypes.AuthTime, true)]
    [InlineData(IanaClaimTypes.AuthTime, false)]
    [InlineData(IanaClaimTypes.AuthTime, null)]
    public async Task AClaimTheProviderDidNotReturn_CostsTheResponseNothing(string claimName, bool? essential)
    {
        var claims = await GetClaimsAsync(
            userInfo: new JsonObject { [IanaClaimTypes.Name] = "Jane" },
            requested: Requested(claimName, essential));

        Assert.NotNull(claims);
        Assert.Equal("Jane", (string?)claims[IanaClaimTypes.Name]);
        Assert.False(claims.ContainsKey(claimName));
    }

    [Fact]
    public async Task ARequestNamingNoIndividualClaims_IsAnsweredLikeAnyOther()
    {
        var claims = await GetClaimsAsync(
            userInfo: new JsonObject { [IanaClaimTypes.Name] = "Jane" },
            requested: null);

        Assert.NotNull(claims);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    [InlineData(null)]
    public async Task AnAcrRequest_CostsTheResponseNothingHere(bool? essential)
    {
        // The acr condition of OIDC Core section 5.5.1.1 concerns the level the ID token states, so it is judged
        // where that token is built; enforced here it would also reach the user-information response
        var claims = await GetClaimsAsync(
            userInfo: new JsonObject { [IanaClaimTypes.Name] = "Jane" },
            requested: Requested(IanaClaimTypes.Acr, essential));

        Assert.NotNull(claims);
    }

    [Fact]
    public async Task EveryClaimTheProviderDidReturn_ReachesTheResponse()
    {
        var claims = await GetClaimsAsync(
            userInfo: new JsonObject
            {
                [IanaClaimTypes.Email] = "jane@example.com",
                [IanaClaimTypes.EmailVerified] = true,
            },
            requested: Requested(IanaClaimTypes.Email, essential: true));

        Assert.NotNull(claims);
        Assert.Equal("jane@example.com", (string?)claims[IanaClaimTypes.Email]);
        Assert.Equal(true, (bool?)claims[IanaClaimTypes.EmailVerified]);
    }

    [Fact]
    public async Task AProviderThatKnowsNobody_StillAnswersNothing()
    {
        // The one absence that is not a claim's: the host found no user at all. It stays distinct from a claim
        // the host does not hold, because there is no response to shape rather than one claim to leave out.
        var claims = await GetClaimsAsync(
            userInfo: null,
            requested: Requested(IanaClaimTypes.Email, essential: true));

        Assert.Null(claims);
    }

    [Fact]
    public async Task TheSubjectIsTheOneTheConverterGives()
    {
        // What a client sees as sub is the converter's answer - a pairwise client gets a pseudonym - and it
        // replaces whatever the provider wrote under that name.
        var claims = await GetClaimsAsync(
            userInfo: new JsonObject { [JwtClaimTypes.Subject] = "whatever-the-provider-says" },
            requested: Requested(IanaClaimTypes.Email, essential: true));

        Assert.NotNull(claims);
        Assert.Equal(ClientFacingSubject, (string?)claims[JwtClaimTypes.Subject]);
    }

    private async Task<JsonObject?> GetClaimsAsync(
        JsonObject? userInfo,
        ICollection<KeyValuePair<string, RequestedClaimDetails>>? requested)
    {
        var authSession = new AuthSession(
            Subject: SessionSubject,
            SessionId: "session_789",
            AuthenticationTime: new DateTimeOffset(2024, 1, 15, 11, 50, 0, TimeSpan.Zero),
            IdentityProvider: "local");

        _userInfoProvider
            .Setup(p => p.GetUserInfoAsync(TestTenant.Matched, authSession, It.IsAny<IEnumerable<string>>()))
            .ReturnsAsync(userInfo);

        return await _provider.GetUserClaimsAsync(
            SingleIssuer.Tenant,
            authSession,
            [Scopes.OpenId],
            requested,
            new ClientInfo(ClientId));
    }

    private static ICollection<KeyValuePair<string, RequestedClaimDetails>> Requested(
        string claimName,
        bool? essential)
        => new Dictionary<string, RequestedClaimDetails>
        {
            [claimName] = new() { Essential = essential },
        };
}
