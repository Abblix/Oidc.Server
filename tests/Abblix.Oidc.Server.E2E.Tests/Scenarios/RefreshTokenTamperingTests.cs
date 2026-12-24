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
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.Model;
using Abblix.Oidc.Server.Model;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Xunit;
using ResponseParameters = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

/// <summary>
/// End-to-end proof that the refresh_token grant runs every presented token through the real JWT
/// validation gate (<c>RefreshTokenGrantHandler</c> → <c>AuthServiceJwtValidator</c> → the real
/// signer) before it ever touches the token store: a tampered refresh token is rejected with
/// <c>invalid_grant</c> however it was mutated. Covers the RFC 8725 attack matrix on the refresh-token
/// path - alg-stripping (§3.1), payload tampering (§2.1), signature corruption, and segment-count
/// confusion (RFC 7515 §7.1) - which the handler's unit tests cannot exercise because they mock the
/// validator. Each test obtains its own genuine refresh token and only ever submits a mutated copy, so
/// the real token is never spent and no rotation/family state is disturbed.
/// </summary>
public class RefreshTokenTamperingTests(TestFactory factory) : TestBase(factory)
{
    // The claim the server keeps a refresh token's resources under, which this project cannot reference
    private const string ResourcesClaim = "abblix_resources";

    /// <summary>
    /// alg-stripping: rewrite the header 'alg' to 'none' and drop the signature.
    /// The library validates it through IAuthServiceJwtValidator with options that carry
    /// RequireValidSignedTokens, so the downgraded token is rejected at the JWT
    /// gate and the grant fails with invalid_grant.
    /// </summary>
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

    /// <summary>
    /// Payload tampering: rewrite the subject (a privilege-escalation attempt) but keep the original
    /// signature. The signature no longer covers the mutated payload, so verification fails and the
    /// grant is rejected with invalid_grant.
    /// </summary>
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

    /// <summary>
    /// Segment-count confusion: append a fourth segment to the genuine three-part JWS. The validator
    /// rejects the 4-part string as malformed rather than stripping the junk and trusting the prefix.
    /// </summary>
    [Fact]
    public async Task AppendedSegment_RefreshToken_IsRejected()
    {
        var (client, discovery, refreshToken) = await ObtainGenuineRefreshTokenAsync();

        await AssertRefreshRejectedAsync(client, discovery, refreshToken + ".injected");
    }

    /// <summary>
    /// Signature corruption: flip the final signature character so it no longer verifies. The grant is
    /// rejected with invalid_grant, proving the signature is actually checked on the refresh path.
    /// </summary>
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

    /// <summary>
    /// A refresh token of a grant for a resource names this server as its audience, so a resource server checking the
    /// audience of a token presented to it refuses it, and keeps the resource in the server's own claim, from which
    /// the access token renewed from it is issued for that resource.
    /// </summary>
    [Fact]
    public async Task ARefreshTokenOfAResourceGrant_NamesThisServer_AndRenewsForTheResource()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var tokens = await ObtainResourceGrantTokensAsync(client, discovery);
        var refreshToken = tokens[TokenRequest.Parameters.RefreshToken]!.GetValue<string>();
        var payload = DecodeJwtPayload(refreshToken);

        using var response = await RefreshAsync(client, discovery, refreshToken);

        Assert.Equal([discovery.Issuer.OriginalString], AudiencesOf(payload));
        Assert.Equal(TestConstants.ApiResource, payload[ResourcesClaim]!.AsArray().Single()!.GetValue<string>());
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var renewed = await RenewedAccessTokenAsync(response);
        Assert.Equal([TestConstants.ApiResource], AudiencesOf(renewed));
        Assert.Null(renewed[ResourcesClaim]);
    }

    /// <summary>
    /// A refresh token holding its grant's resource in the audience and carrying no claim of the server's for it, as
    /// one issued by 2.4, is renewed for that resource, and only under this server's issuer: its readers leave out the
    /// audience check and no other.
    /// </summary>
    [Theory]
    [InlineData(false, HttpStatusCode.OK)]
    [InlineData(true, HttpStatusCode.BadRequest)]
    public async Task ARefreshTokenHoldingItsResourceInTheAudience_IsRenewedForIt_OnlyUnderThisIssuer(
        bool anotherIssuer, HttpStatusCode expected)
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var tokens = await ObtainResourceGrantTokensAsync(client, discovery);
        var refreshToken = tokens[TokenRequest.Parameters.RefreshToken]!.GetValue<string>();

        var resigned = await ResignAsync(refreshToken, payload =>
        {
            payload[JwtClaimTypes.Audience] = TestConstants.ApiResource;
            payload.Remove(ResourcesClaim);
            if (anotherIssuer)
                payload[IanaClaimTypes.Iss] = "https://another.example.com";
        });
        using var response = await RefreshAsync(client, discovery, resigned);

        Assert.Equal(expected, response.StatusCode);
        if (expected == HttpStatusCode.OK)
            Assert.Equal([TestConstants.ApiResource], AudiencesOf(await RenewedAccessTokenAsync(response)));
    }

    private static async Task<JsonObject> RenewedAccessTokenAsync(HttpResponseMessage response)
    {
        var body = JsonNode.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))!;
        return DecodeJwtPayload(body[ResponseParameters.AccessToken]!.GetValue<string>());
    }

    private static string[] AudiencesOf(JsonObject payload) => payload[JwtClaimTypes.Audience] switch
    {
        JsonArray array => [.. array.Select(node => node!.GetValue<string>())],
        { } single => [single.GetValue<string>()],
        _ => [],
    };

    private async Task<string> ResignAsync(string jwt, Action<JsonObject> edit)
    {
        var parts = jwt.Split('.');
        var header = JsonNode.Parse(Encoding.UTF8.GetString(Base64UrlDecode(parts[0])))!.AsObject();
        var payload = JsonNode.Parse(Encoding.UTF8.GetString(Base64UrlDecode(parts[1])))!.AsObject();
        edit(payload);

        var key = Factory.Services.GetRequiredService<IOptions<OidcOptions>>().Value.SigningKeys.First();
        var token = new JsonWebToken
        {
            Header = new JsonWebTokenHeader(header),
            Payload = new JsonWebTokenPayload(payload),
        };
        return await Factory.Services.GetRequiredService<IJsonWebTokenCreator>().IssueAsync(token, key);
    }

    /// <summary>
    /// Obtains a genuine refresh token (confidential client, auth-code flow with <c>offline_access</c>)
    /// via the shared helper, returning it together with the client and discovery document used to get it.
    /// </summary>
    private async Task<(HttpClient Client, DiscoveryDocument Discovery, string RefreshToken)> ObtainGenuineRefreshTokenAsync()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var tokens = await ObtainConfidentialOfflineTokensAsync(client, discovery);
        var refreshToken = tokens[TokenRequest.Parameters.RefreshToken]!.GetValue<string>();
        return (client, discovery, refreshToken);
    }

    private static Task<HttpResponseMessage> RefreshAsync(
        HttpClient client, DiscoveryDocument discovery, string refreshToken)
        => FormPostHelpers.PostFormAsync(client, discovery.TokenEndpoint, new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.RefreshToken,
            [TokenRequest.Parameters.RefreshToken] = refreshToken,
            [ClientRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
            [ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret,
        });

    private static async Task AssertRefreshRejectedAsync(
        HttpClient client, DiscoveryDocument discovery, string refreshToken)
    {
        using var response = await RefreshAsync(client, discovery, refreshToken);

        var raw = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        var body = JsonNode.Parse(raw)!.AsObject();
        Assert.Equal(ErrorCodes.InvalidGrant, body[ResponseParameters.Error]!.GetValue<string>());
    }

    private static string Base64UrlEncode(string value) =>
        Convert.ToBase64String(Encoding.UTF8.GetBytes(value)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}
