// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Linq;
using System.Text.Json.Nodes;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.Tokens;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Features.UserAuthentication;

/// <summary>
/// The additional claims of a session are the host's own: they reach the token under names the server does not use,
/// and leave every claim the server writes, or leaves out, as it decided.
/// </summary>
public class AuthSessionExtensionsTests
{
    private const string HostClaim = "tenant";

    private static readonly DateTimeOffset AuthenticatedAt = DateTimeOffset.FromUnixTimeSeconds(1_700_000_000);
    private static readonly DateTimeOffset IssuedAt = DateTimeOffset.FromUnixTimeSeconds(1_700_000_100);

    private static AuthSession Session(JsonObject additionalClaims)
        => new("alice", "alice-session", AuthenticatedAt, "local") { AdditionalClaims = additionalClaims };

    private static JsonWebTokenPayload IssuedPayload() => new(new JsonObject())
    {
        JwtId = "token-id",
        IssuedAt = IssuedAt,
        NotBefore = IssuedAt,
        ExpiresAt = IssuedAt + TimeSpan.FromMinutes(5),
        Issuer = TestConstants.DefaultIssuer.OriginalString,
    };

    [Theory]
    [InlineData(JwtClaimTypes.Subject)]
    [InlineData(JwtClaimTypes.SessionId)]
    [InlineData(JwtClaimTypes.AuthenticationTime)]
    [InlineData(JwtClaimTypes.IdentityProvider)]
    [InlineData(JwtClaimTypes.JwtId)]
    [InlineData(JwtClaimTypes.IssuedAt)]
    [InlineData(JwtClaimTypes.NotBefore)]
    [InlineData(JwtClaimTypes.ExpiresAt)]
    [InlineData(JwtClaimTypes.Issuer)]
    public void AClaimTheServerWrites_KeepsItsValue(string claimType)
    {
        var expected = IssuedPayload();
        Session([]).ApplyTo(expected);
        var payload = IssuedPayload();

        Session(new JsonObject { [claimType] = 4_102_444_800 }).ApplyTo(payload);

        Assert.Equal(expected.Json[claimType]!.ToJsonString(), payload.Json[claimType]!.ToJsonString());
    }

    [Theory]
    [InlineData(JwtClaimTypes.Email)]
    [InlineData(JwtClaimTypes.EmailVerified)]
    [InlineData(JwtClaimTypes.AuthContextClassRef)]
    [InlineData(JwtClaimTypes.AuthenticationMethodReferences)]
    [InlineData(IanaClaimTypes.Cnf)]
    [InlineData(IanaClaimTypes.AuthorizationDetails)]
    [InlineData(IanaClaimTypes.Act)]
    [InlineData(IanaClaimTypes.MayAct)]
    public void AClaimTheServerLeavesOut_StaysOut(string claimType)
    {
        var payload = IssuedPayload();

        Session(new JsonObject { [claimType] = new JsonObject { [JwtClaimTypes.Subject] = "another" } }).ApplyTo(payload);
        new AuthorizationContext("client", [Scopes.OpenId], null).ApplyTo(payload);

        Assert.False(payload.Json.ContainsKey(claimType));
    }

    [Theory]
    [InlineData(JwtClaimTypes.GrantId)]
    [InlineData("a_claim_only_the_token_service_knows")]
    public void AClaimTheTokenAlreadyCarries_KeepsItsValue(string claimType)
    {
        var payload = IssuedPayload();
        payload.Json[claimType] = "written";

        Session(new JsonObject { [claimType] = "another" }).ApplyTo(payload);

        Assert.Equal("written", payload.Json[claimType]!.GetValue<string>());
    }

    // The grant id is read back, so an access token issued at a refresh belongs to the grant and is refused with it
    [Fact]
    public void ReadingATokenBack_TakesTheHostsClaimsAndTheGrantIdAlone()
    {
        var payload = IssuedPayload();
        payload.GrantId = "grant";
        Session(new JsonObject { [HostClaim] = "acme" }).ApplyTo(payload);
        payload.Json[IanaClaimTypes.MayAct] = new JsonObject { [JwtClaimTypes.Subject] = "service" };
        // Written as into a refresh token, whose resources and audiences are kept in the server's own claims
        RefreshTokenResources.ApplyTo(
            new AuthorizationContext("client", [Scopes.OpenId], new RequestedClaims(), [new Uri("https://api.example.com")])
            {
                Nonce = "nonce",
                ProofKeyThumbprint = "client-key",
                AuthorizationDetails = new JsonArray(new JsonObject { ["type"] = "payment" }),
                Actor = new JsonObject { [JwtClaimTypes.Subject] = "service" },
                Audiences = ["billing"],
            },
            payload);

        var session = payload.ToAuthSession();

        Assert.Equal([JwtClaimTypes.GrantId, HostClaim], session.AdditionalClaims!.Select(claim => claim.Key));
    }

    [Fact]
    public void AClaimOfTheHostsOwn_ReachesTheToken()
    {
        var payload = IssuedPayload();

        Session(new JsonObject { [HostClaim] = "acme" }).ApplyTo(payload);

        Assert.Equal("acme", payload.Json[HostClaim]!.GetValue<string>());
    }
}
