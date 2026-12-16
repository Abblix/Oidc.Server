// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using System.Net.Http.Headers;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.Model;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Model;
using Microsoft.AspNetCore.Http;
using Xunit;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

public class DPoPUserInfoTests(TestFactory factory) : DPoPTestBase(factory)
{
    [Fact]
    public async Task UserInfo_with_dpop_bound_token_and_matching_proof_succeeds()
    {
        using var proofKey = new DPoPProofGenerator();
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var accessToken = await ObtainDPoPBoundAccessTokenAsync(client, discovery, proofKey);

        // RFC 9449 section 7.1: proof must carry ath = base64url(sha256(access_token)).
        var userInfoProof = proofKey.BuildProof(
            HttpMethods.Get, discovery.UserInfoEndpoint!, accessToken: accessToken);

        var response = await SendUserInfoAsync(
            client, discovery, accessToken, userInfoProof, scheme: TokenTypes.DPoP);

        var body = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.True(response.IsSuccessStatusCode, $"/userinfo failed: {(int)response.StatusCode} {body}");
    }

    [Fact]
    public async Task UserInfo_dpop_bound_token_presented_as_bearer_is_rejected()
    {
        // RFC 9449 section 7.2: a DPoP-bound token received as bearer MUST be rejected, and section 7.1
        // asks for a WWW-Authenticate: DPoP challenge.
        using var proofKey = new DPoPProofGenerator();
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var accessToken = await ObtainDPoPBoundAccessTokenAsync(client, discovery, proofKey);

        var response = await SendUserInfoAsync(
            client, discovery, accessToken, proofJwt: null, scheme: TokenTypes.Bearer);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Contains(response.Headers.WwwAuthenticate, h => h.Scheme == TokenTypes.DPoP);
    }

    [Fact]
    public async Task UserInfo_unbound_token_presented_as_dpop_is_rejected()
    {
        // Not a spec MUST: a token with no cnf.jkt is refused over DPoP, so a Bearer-issued token cannot
        // pass as DPoP and slip past policy keyed on the presentation mode.
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        var tokenResponse = await DriveParAuthorizeTokenAsync(
            client, discovery,
            clientId: TestConstants.DPoPOpportunisticClientId,
            parProof: null, tokenProof: null);
        var unboundAccessToken = tokenResponse[TokenResponse.Parameters.AccessToken]!.GetValue<string>();

        // Attach a syntactically valid proof to make sure the rejection is about the
        // token's binding state, not about a missing proof header.
        using var proofKey = new DPoPProofGenerator();
        var proof = proofKey.BuildProof(
            HttpMethods.Get, discovery.UserInfoEndpoint!, accessToken: unboundAccessToken);

        var response = await SendUserInfoAsync(
            client, discovery, unboundAccessToken, proof, scheme: TokenTypes.DPoP);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Contains(response.Headers.WwwAuthenticate, h => h.Scheme == TokenTypes.DPoP);
    }

    [Fact]
    public async Task UserInfo_dpop_bound_token_with_proof_signed_by_different_key_is_rejected()
    {
        using var bindingKey = new DPoPProofGenerator();
        using var attackerKey = new DPoPProofGenerator();
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var accessToken = await ObtainDPoPBoundAccessTokenAsync(client, discovery, bindingKey);

        // The attacker holds the token but not its private key. RFC 9449 section 7.1: the 401 SHOULD carry
        // a WWW-Authenticate: DPoP challenge.
        var attackerProof = attackerKey.BuildProof(
            HttpMethods.Get, discovery.UserInfoEndpoint!, accessToken: accessToken);

        var response = await SendUserInfoAsync(
            client, discovery, accessToken, attackerProof, scheme: TokenTypes.DPoP);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Contains(response.Headers.WwwAuthenticate, h => h.Scheme == TokenTypes.DPoP);
    }

    // UserInfo reads client parameters from the form only, so a repeated one in a GET query repeats nothing.
    [Fact]
    public async Task UserInfo_client_parameters_in_the_query_are_not_read()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var tokenResponse = await DriveParAuthorizeTokenAsync(
            client, discovery,
            clientId: TestConstants.DPoPOpportunisticClientId,
            parProof: null, tokenProof: null);
        var accessToken = tokenResponse[TokenResponse.Parameters.AccessToken]!.GetValue<string>();

        using var request = new HttpRequestMessage(
            HttpMethod.Get,
            $"{discovery.UserInfoEndpoint}?{ClientRequest.Parameters.ClientId}=a&{ClientRequest.Parameters.ClientId}=b");
        request.Headers.Authorization = new AuthenticationHeaderValue(TokenTypes.Bearer, accessToken);
        var response = await client.SendAsync(request, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    private static async Task<string> ObtainDPoPBoundAccessTokenAsync(
        HttpClient client,
        DiscoveryDocument discovery,
        DPoPProofGenerator proofKey)
    {
        var tokenProof = proofKey.BuildProof(HttpMethods.Post, discovery.TokenEndpoint);
        var tokenResponse = await DriveParAuthorizeTokenAsync(
            client, discovery,
            clientId: TestConstants.DPoPOpportunisticClientId,
            parProof: null, tokenProof: tokenProof);
        AssertDPoPBound(tokenResponse, expectedThumbprint: proofKey.Thumbprint);
        return tokenResponse[TokenResponse.Parameters.AccessToken]!.GetValue<string>();
    }

    private static async Task<HttpResponseMessage> SendUserInfoAsync(
        HttpClient client,
        DiscoveryDocument discovery,
        string accessToken,
        string? proofJwt,
        string scheme)
    {
        Assert.NotNull(discovery.UserInfoEndpoint);
        using var request = new HttpRequestMessage(HttpMethod.Get, discovery.UserInfoEndpoint);
        request.Headers.Authorization = new AuthenticationHeaderValue(scheme, accessToken);
        if (proofJwt is not null)
            request.WithDPoPHeader(proofJwt);
        return await client.SendAsync(request);
    }
}
