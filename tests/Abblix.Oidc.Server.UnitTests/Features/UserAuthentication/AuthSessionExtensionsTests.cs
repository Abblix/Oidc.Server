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

// Hosts often copy an upstream provider's claims here, so they carry names the token already uses.
// Written over the token's own, they would decide who it is about and how long it lives.
public class AuthSessionExtensionsTests
{
    private static readonly DateTimeOffset AuthenticatedAt = DateTimeOffset.FromUnixTimeSeconds(1_700_000_000);
    private static readonly DateTimeOffset IssuedAt = DateTimeOffset.FromUnixTimeSeconds(1_700_000_100);

    private static AuthSession Session(JsonObject additionalClaims) => new(
        "alice", "alice-session", AuthenticatedAt, "local")
    {
        AdditionalClaims = additionalClaims,
    };

    private static JsonWebTokenPayload IssuedPayload() => new(new JsonObject())
    {
        JwtId = "token-id",
        IssuedAt = IssuedAt,
        ExpiresAt = IssuedAt + TimeSpan.FromMinutes(5),
        Issuer = TestConstants.DefaultIssuer.OriginalString,
    };

    [Fact]
    public void Additional_claims_named_like_session_claims_do_not_replace_the_session()
    {
        var payload = IssuedPayload();

        Session(new JsonObject
        {
            [JwtClaimTypes.Subject] = "mallory",
            [IanaClaimTypes.Sid] = "forged-session",
            [IanaClaimTypes.AuthTime] = 1,
        }).ApplyTo(payload);

        Assert.Equal(("alice", "alice-session", AuthenticatedAt),
            (payload.Subject, payload.SessionId, payload.AuthenticationTime));
    }

    [Fact]
    public void Additional_claims_do_not_replace_what_the_token_already_carries()
    {
        var payload = IssuedPayload();

        Session(new JsonObject
        {
            [JwtClaimTypes.ExpiresAt] = 4_102_444_800,
            [JwtClaimTypes.Issuer] = "https://forged.example.com",
            [JwtClaimTypes.JwtId] = "forged-id",
        }).ApplyTo(payload);

        Assert.Equal(IssuedAt + TimeSpan.FromMinutes(5), payload.ExpiresAt);
        Assert.Equal(TestConstants.DefaultIssuer.OriginalString, payload.Issuer);
        Assert.Equal("token-id", payload.JwtId);
    }

    [Fact]
    public void Additional_claims_named_like_a_session_claim_the_session_leaves_empty_are_not_written()
    {
        var payload = IssuedPayload();

        Session(new JsonObject { [IanaClaimTypes.Email] = "mallory@example.com" }).ApplyTo(payload);

        Assert.Null(payload.Email);
    }

    [Fact]
    public void Additional_claims_do_not_replace_a_claim_only_the_token_service_knows()
    {
        var payload = IssuedPayload();
        payload.Json["token_service_claim"] = "written";

        Session(new JsonObject { ["token_service_claim"] = "forged" }).ApplyTo(payload);

        Assert.Equal("written", payload.Json["token_service_claim"]!.GetValue<string>());
    }

    // The authorization decides binding, details and actor, so a session claim loses even where it says nothing.
    [Fact]
    public void A_session_adds_no_binding_details_or_actor_the_authorization_did_not_make()
    {
        var payload = IssuedPayload();

        Session(new JsonObject
        {
            [IanaClaimTypes.Cnf] = new JsonObject { ["jkt"] = "attacker-key" },
            [IanaClaimTypes.AuthorizationDetails] = new JsonArray(new JsonObject { ["type"] = "payment" }),
            [IanaClaimTypes.Act] = new JsonObject { [JwtClaimTypes.Subject] = "mallory" },
            [IanaClaimTypes.MayAct] = new JsonObject { [JwtClaimTypes.Subject] = "mallory" },
        }).ApplyTo(payload);
        new AuthorizationContext("client", [Scopes.OpenId], null).ApplyTo(payload);

        Assert.False(payload.Json.ContainsKey(IanaClaimTypes.Cnf));
        Assert.False(payload.Json.ContainsKey(IanaClaimTypes.AuthorizationDetails));
        Assert.False(payload.Json.ContainsKey(IanaClaimTypes.Act));
        Assert.False(payload.Json.ContainsKey(IanaClaimTypes.MayAct));
    }

    // Taken for the host's own, the token's claims would be carried into the next token.
    [Fact]
    public void Reading_a_token_back_into_a_session_leaves_the_tokens_own_claims_out()
    {
        var payload = IssuedPayload();
        Session(new JsonObject { ["tenant"] = "acme" }).ApplyTo(payload);
        payload.Json[OidcClaimTypes.GrantId] = "grant";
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

        Assert.Equal(["tenant"], session.AdditionalClaims!.Select(claim => claim.Key));
    }

    [Fact]
    public void Additional_claims_of_their_own_reach_the_token()
    {
        var payload = IssuedPayload();

        Session(new JsonObject { ["tenant"] = "acme" }).ApplyTo(payload);

        Assert.Equal("acme", payload.Json["tenant"]!.GetValue<string>());
    }
}
