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
using System.Text.Json.Nodes;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.UnitTests.TestInfrastructure;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Common;

public class AuthorizationContextExtensionsTests
{
    private static readonly string Issuer = TestConstants.DefaultIssuer.OriginalString;

    [Fact]
    public void SerializeDeserializeTest()
    {
        var ac = new AuthorizationContext(
            "clientId",
            ["scope1", "scope2"],
            new RequestedClaims { UserInfo = new Dictionary<string, RequestedClaimDetails>
            {
                { "abc", new RequestedClaimDetails { Essential = true } },
            }});

        // The issuer is set first because ApplyTo needs it for the audience: every token service sets it in
        // the same initializer, and a payload without one cannot say who is meant to consume the token.
        var payload = new JsonWebTokenPayload(new JsonObject()) { Issuer = Issuer };
        ac.ApplyTo(payload);
        Assert.Contains(payload.Json, claim => claim.Key == "requested_claims");

        var ac2 = payload.ToAuthorizationContext();
        Assert.NotNull(ac2.RequestedClaims);
        Assert.NotNull(ac2.RequestedClaims.UserInfo);
        Assert.True(ac2.RequestedClaims.UserInfo["abc"].Essential);
    }

    [Fact]
    public void Resources_RoundTrip_Through_AudienceClaim()
    {
        // RFC 8707 resource indicators go into aud and come back as Resources when the token is re-read,
        // as on refresh.
        var resources = new[] { new Uri("https://api1.example.com/"), new Uri("https://api2.example.com/") };
        var ac = new AuthorizationContext("clientId", ["scope1"], null, resources);

        var payload = new JsonWebTokenPayload(new JsonObject());
        ac.ApplyTo(payload);

        Assert.Equal(
            new[] { "https://api1.example.com/", "https://api2.example.com/" },
            payload.Audiences.ToArray());

        var ac2 = payload.ToAuthorizationContext();
        Assert.Equal(resources, ac2.Resources);
    }

    [Fact]
    public void NoResources_AudienceFallsBackToIssuer()
    {
        // RFC 9068 section 3 wants a default resource in aud; with none configured this server is the
        // consumer, so aud is the issuer, not the client id, and re-reading it yields no resources.
        var ac = new AuthorizationContext("clientId", ["scope1"], null);

        var payload = new JsonWebTokenPayload(new JsonObject()) { Issuer = Issuer };
        ac.ApplyTo(payload);

        Assert.Equal([Issuer], payload.Audiences.ToArray());

        var ac2 = payload.ToAuthorizationContext();
        Assert.Null(ac2.Resources);
    }

    [Fact]
    public void RequestedResource_SurvivesTheIssuerFallback()
    {
        var requested = new Uri("https://api.example.com");
        var ac = new AuthorizationContext("clientId", ["scope1"], null, [requested]);

        var payload = new JsonWebTokenPayload(new JsonObject()) { Issuer = Issuer };
        ac.ApplyTo(payload);

        Assert.Equal([requested.OriginalString], payload.Audiences.ToArray());

        var resources = payload.ToAuthorizationContext().Resources;
        Assert.NotNull(resources);
        Assert.Equal([requested], resources);
    }

    // RFC 9068 section 3 wants a default resource indicator in aud when the request names none, rather
    // than the client id, which names the party that asked for the token.

    private static readonly Uri DefaultApi = new("https://api.example.com");

    [Fact]
    public void WithDefaultResource_NoAudienceNamed_TakesTheDefault()
    {
        var context = new AuthorizationContext("clientId", ["scope1"], null);

        var result = context.WithDefaultResource(DefaultApi);

        Assert.NotNull(result.Resources);
        Assert.Equal([DefaultApi], result.Resources);

        var payload = new JsonWebTokenPayload(new JsonObject());
        result.ApplyTo(payload);
        Assert.Equal([DefaultApi.OriginalString], payload.Audiences.ToArray());
    }

    [Fact]
    public void WithDefaultResource_NoDefaultConfigured_LeavesContextUnchanged()
    {
        var context = new AuthorizationContext("clientId", ["scope1"], null);

        var result = context.WithDefaultResource(null);

        Assert.Same(context, result);
        Assert.Null(result.Resources);
    }

    [Fact]
    public void WithDefaultResource_ResourceAlreadyNamed_LeavesContextUnchanged()
    {
        var requested = new Uri("https://orders.example.com");
        var context = new AuthorizationContext("clientId", ["scope1"], null) { Resources = [requested] };

        var result = context.WithDefaultResource(DefaultApi);

        Assert.Same(context, result);
        Assert.NotNull(result.Resources);
        Assert.Equal([requested], result.Resources);
    }

    [Fact]
    public void WithDefaultResource_AudienceAlreadyNamed_LeavesContextUnchanged()
    {
        var context = new AuthorizationContext("clientId", ["scope1"], null) { Audiences = ["urn:orders"] };

        var result = context.WithDefaultResource(DefaultApi);

        Assert.Same(context, result);
        Assert.Null(result.Resources);
    }
}
