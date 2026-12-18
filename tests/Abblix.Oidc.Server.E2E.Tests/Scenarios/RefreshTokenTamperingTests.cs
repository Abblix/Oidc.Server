// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.Model;
using Abblix.Oidc.Server.Model;
using Xunit;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

// Driven through the real validator: the mutations of RFC 8725 sections 2.1 and 3.1 and of RFC 7515 section 7.1.
// Only mutated copies are submitted, so the genuine token is never spent and its rotation state is untouched.
public class RefreshTokenTamperingTests(TestFactory factory) : TestBase(factory)
{
    [Fact]
    public async Task AlgStrippedToNone_RefreshToken_IsRejected()
    {
        var (client, discovery, refreshToken) = await ObtainGenuineRefreshTokenAsync();

        var parts = refreshToken.Split('.');
        var header = JsonNode.Parse(Encoding.UTF8.GetString(Base64UrlDecode(parts[0])))!.AsObject();
        header["alg"] = SigningAlgorithms.None;
        header.Remove(JwtClaimTypes.KeyId);
        var tampered = $"{Base64UrlEncode(header.ToJsonString())}.{parts[1]}.";

        await AssertRefreshRejectedAsync(client, discovery, tampered);
    }

    [Fact]
    public async Task TamperedPayload_RefreshToken_IsRejected()
    {
        var (client, discovery, refreshToken) = await ObtainGenuineRefreshTokenAsync();

        var parts = refreshToken.Split('.');
        var payload = JsonNode.Parse(Encoding.UTF8.GetString(Base64UrlDecode(parts[1])))!.AsObject();
        payload[IanaClaimTypes.Sub] = "attacker";
        var tampered = $"{parts[0]}.{Base64UrlEncode(payload.ToJsonString())}.{parts[2]}";

        await AssertRefreshRejectedAsync(client, discovery, tampered);
    }

    [Fact]
    public async Task AppendedSegment_RefreshToken_IsRejected()
    {
        var (client, discovery, refreshToken) = await ObtainGenuineRefreshTokenAsync();

        await AssertRefreshRejectedAsync(client, discovery, refreshToken + ".injected");
    }

    [Fact]
    public async Task CorruptedSignature_RefreshToken_IsRejected()
    {
        var (client, discovery, refreshToken) = await ObtainGenuineRefreshTokenAsync();

        var parts = refreshToken.Split('.');
        var signature = parts[2];
        var flipped = signature[^1] == 'A' ? 'B' : 'A';
        var tampered = $"{parts[0]}.{parts[1]}.{signature[..^1]}{flipped}";

        await AssertRefreshRejectedAsync(client, discovery, tampered);
    }

    private async Task<(HttpClient Client, DiscoveryDocument Discovery, string RefreshToken)> ObtainGenuineRefreshTokenAsync()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var tokens = await ObtainConfidentialOfflineTokensAsync(client, discovery);
        var refreshToken = tokens[TokenResponse.Parameters.RefreshToken]!.GetValue<string>();
        return (client, discovery, refreshToken);
    }

    private static async Task AssertRefreshRejectedAsync(
        HttpClient client, DiscoveryDocument discovery, string refreshToken)
    {
        var response = await FormPostHelpers.PostFormAsync(client, discovery.TokenEndpoint, new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.RefreshToken,
            [TokenRequest.Parameters.RefreshToken] = refreshToken,
            [ClientRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
            [ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret,
        });

        var raw = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        var body = JsonNode.Parse(raw)!.AsObject();
        Assert.Equal(ErrorCodes.InvalidGrant, body[ErrorResponse.Parameters.Error]!.GetValue<string>());
    }

    private static string Base64UrlEncode(string value) =>
        Convert.ToBase64String(Encoding.UTF8.GetBytes(value)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}
