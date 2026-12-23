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

namespace Abblix.Oidc.Server.UnitTests.Features.UserInfo;

/// <summary>
/// What an individual claims request does to the response, per OpenID Connect Core 1.0 section 5.5.1: "the
/// Authorization Server MUST NOT generate an error when Claims are not returned, whether they are Essential or
/// Voluntary, unless otherwise specified in the description of the specific claim".
/// </summary>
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
            .Setup(p => p.GetRequestedClaims(It.IsAny<IEnumerable<string>>(), It.IsAny<IEnumerable<string>?>()))
            .Returns<IEnumerable<string>, IEnumerable<string>?>((_, requested) => requested ?? []);

        var subjectTypeConverter = new Mock<ISubjectTypeConverter>(MockBehavior.Strict);
        subjectTypeConverter
            .Setup(c => c.Convert(SessionSubject, It.IsAny<ClientInfo>()))
            .Returns(ClientFacingSubject);

        _provider = new UserClaimsProvider(
            NullLogger<UserClaimsProvider>.Instance,
            _userInfoProvider.Object,
            scopeClaimsProvider.Object,
            subjectTypeConverter.Object);
    }

    /// <summary>
    /// Both claims are in the specification's own example (section 5.5): <c>email</c>, which a provider may not hold,
    /// and <c>auth_time</c>, which the ID token takes from the session.
    /// </summary>
    [Theory]
    [InlineData(JwtClaimTypes.Email, true)]
    [InlineData(JwtClaimTypes.Email, false)]
    [InlineData(JwtClaimTypes.Email, null)]
    [InlineData(JwtClaimTypes.AuthenticationTime, true)]
    [InlineData(JwtClaimTypes.AuthenticationTime, false)]
    [InlineData(JwtClaimTypes.AuthenticationTime, null)]
    public async Task AClaimTheProviderDidNotReturn_CostsTheResponseNothing(string claimName, bool? essential)
    {
        var claims = await GetClaimsAsync(
            userInfo: new JsonObject { [IanaClaimTypes.Name] = "Jane" },
            requested: Requested(claimName, essential));

        Assert.NotNull(claims);
        Assert.Equal("Jane", (string?)claims![IanaClaimTypes.Name]);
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
        // The condition section 5.5.1.1 puts on acr is about the ID token, and is judged where the token is built.
        var claims = await GetClaimsAsync(
            userInfo: new JsonObject { [IanaClaimTypes.Name] = "Jane" },
            requested: Requested(JwtClaimTypes.AuthContextClassRef, essential));

        Assert.NotNull(claims);
    }

    [Fact]
    public async Task EveryClaimTheProviderDidReturn_ReachesTheResponse()
    {
        var claims = await GetClaimsAsync(
            userInfo: new JsonObject
            {
                [JwtClaimTypes.Email] = "jane@example.com",
                [JwtClaimTypes.EmailVerified] = true,
            },
            requested: Requested(JwtClaimTypes.Email, essential: true));

        Assert.NotNull(claims);
        Assert.Equal("jane@example.com", (string?)claims![JwtClaimTypes.Email]);
        Assert.Equal(true, (bool?)claims[JwtClaimTypes.EmailVerified]);
    }

    [Fact]
    public async Task AProviderThatKnowsNobody_StillAnswersNothing()
    {
        var claims = await GetClaimsAsync(
            userInfo: null,
            requested: Requested(JwtClaimTypes.Email, essential: true));

        Assert.Null(claims);
    }

    [Fact]
    public async Task TheSubjectIsTheOneTheConverterGives()
    {
        var claims = await GetClaimsAsync(
            userInfo: new JsonObject { [JwtClaimTypes.Subject] = "whatever-the-provider-says" },
            requested: Requested(JwtClaimTypes.Email, essential: true));

        Assert.NotNull(claims);
        Assert.Equal(ClientFacingSubject, (string?)claims![JwtClaimTypes.Subject]);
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
            .Setup(p => p.GetUserInfoAsync(authSession, It.IsAny<IEnumerable<string>>()))
            .ReturnsAsync(userInfo);

        return await _provider.GetUserClaimsAsync(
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
