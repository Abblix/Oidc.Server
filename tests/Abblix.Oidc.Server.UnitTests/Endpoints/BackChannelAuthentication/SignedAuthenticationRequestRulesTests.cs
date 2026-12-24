// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System;
using System.Text.Json.Nodes;
using Abblix.Jwt;
using Abblix.Oidc.Server.Endpoints.BackChannelAuthentication.RequestFetching;
using Xunit;

namespace Abblix.Oidc.Server.UnitTests.Endpoints.BackChannelAuthentication;

/// <summary>
/// The rule that a signed authentication request names its issuer, which the token validation of the library asks as
/// well, so only the rule itself shows it.
/// </summary>
public class SignedAuthenticationRequestRulesTests
{
    private const string Server = "https://server.example.com";

    [Theory]
    [InlineData("\"client-1\"", true)]
    [InlineData("\"\"", false)]
    [InlineData("null", false)]
    [InlineData("5", false)]
    [InlineData(null, false)]
    public void ASignedRequestNamesItsIssuer(string? issuer, bool accepted)
    {
        var token = new JsonWebToken
        {
            Header = { Algorithm = SigningAlgorithms.RS256 },
            Payload =
            {
                Audiences = [Server],
                JwtId = "jti-1",
                IssuedAt = DateTimeOffset.UnixEpoch,
                NotBefore = DateTimeOffset.UnixEpoch,
                ExpiresAt = DateTimeOffset.UnixEpoch.AddMinutes(5),
            },
        };
        if (issuer is not null)
            token.Payload.Json[JwtClaimTypes.Issuer] = JsonNode.Parse(issuer);

        var reason = SignedAuthenticationRequestRules.WhyRefused(token, Server, [SigningAlgorithms.RS256]);

        Assert.Equal(accepted, reason is null);
    }
}
