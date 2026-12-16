// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using System.Net.Http.Headers;
using System.Text.Json.Nodes;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.Model;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Model;
using Microsoft.AspNetCore.Http;
using Xunit;
using HttpRequestHeaders = Abblix.Oidc.Server.Common.Constants.HttpRequestHeaders;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

// RFC 9449 sections 8 and 9 nonce challenges, on a host requiring the nonce at the token and
// UserInfo endpoints
public class DPoPNonceTests(NonceEnabledTestFactory factory) : TestBase(factory)
{
    private const string Realm = "realm";
    private const string Algorithms = "algs";

    [Fact]
    public async Task Token_endpoint_with_proof_lacking_nonce_returns_use_dpop_nonce_challenge_with_header()
    {
        using var proofKey = new DPoPProofGenerator();
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        var (_, _, nonce, challengeBody, challengeResponse) =
            await NavigateTokenNonceChallengeAsync(client, discovery, proofKey);

        Assert.Equal(HttpStatusCode.BadRequest, challengeResponse.StatusCode);
        Assert.Equal(ErrorCodes.UseDPoPNonce, challengeBody[ErrorResponse.Parameters.Error]!.GetValue<string>());
        Assert.False(string.IsNullOrEmpty(nonce));
    }

    [Fact]
    public async Task Token_endpoint_retry_with_nonce_from_challenge_succeeds()
    {
        using var proofKey = new DPoPProofGenerator();
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        var tokenBody = await ObtainDPoPBoundTokenViaNonceFlowAsync(client, discovery, proofKey);

        Assert.Equal(TokenTypes.DPoP,
            tokenBody[TokenResponse.Parameters.TokenType]!.GetValue<string>());
    }

    [Fact]
    public async Task UserInfo_with_dpop_proof_lacking_nonce_returns_use_dpop_nonce_challenge()
    {
        // No nonce on the proof - RS issues a fresh nonce challenge
        // (RFC 9449 section 9 + section 7.1 SHOULD WWW-Authenticate: DPoP).
        var response = await SendUserInfoWithoutNonceAsync();

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        var (dpop, _) = DualChallengeReader.Challenges(response);
        Assert.Equal(ErrorCodes.UseDPoPNonce, dpop.Parameters[ErrorResponse.Parameters.Error]);
        Assert.True(response.Headers.TryGetValues(HttpRequestHeaders.DPoPNonce, out var nonceValues),
            "UserInfo challenge response missing DPoP-Nonce header");
        Assert.False(string.IsNullOrEmpty(nonceValues.First()));
    }

    // RFC 9449 sections 9 and 7.2: the token was presented over DPoP, so the error goes on the DPoP
    // challenge and the Bearer one beside it stays bare.
    [Fact]
    public async Task UserInfo_nonce_refusal_carries_its_error_on_the_dpop_challenge_and_none_on_the_bearer_one()
    {
        var response = await SendUserInfoWithoutNonceAsync();

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        var (dpop, bearer) = DualChallengeReader.Challenges(response);
        ChallengeAssert.Carries(
            dpop,
            TokenTypes.DPoP,
            (Realm, null),
            (ErrorResponse.Parameters.Error, ErrorCodes.UseDPoPNonce),
            (ErrorResponse.Parameters.ErrorDescription, null),
            (Algorithms, null));
        ChallengeAssert.Carries(bearer, TokenTypes.Bearer, (Realm, null));
    }

    [Fact]
    public async Task UserInfo_retry_with_nonce_from_challenge_succeeds()
    {
        using var proofKey = new DPoPProofGenerator();
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var accessToken = (await ObtainDPoPBoundTokenViaNonceFlowAsync(client, discovery, proofKey))
            [TokenResponse.Parameters.AccessToken]!.GetValue<string>();

        var firstProof = proofKey.BuildProof(
            HttpMethods.Get, discovery.UserInfoEndpoint!, accessToken: accessToken);
        var challenge = await SendUserInfoAsync(client, discovery, accessToken, firstProof);
        Assert.Equal(HttpStatusCode.Unauthorized, challenge.StatusCode);
        var nonce = challenge.Headers.GetValues(HttpRequestHeaders.DPoPNonce).First();

        var secondProof = proofKey.BuildProof(
            HttpMethods.Get, discovery.UserInfoEndpoint!, accessToken: accessToken, nonce: nonce);
        var success = await SendUserInfoAsync(client, discovery, accessToken, secondProof);

        var raw = await success.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.True(success.IsSuccessStatusCode,
            $"/userinfo retry failed: {(int)success.StatusCode} {raw}");
    }

    // Stops after the first token call: RFC 9449 section 8 leaves the code spendable for the retry.
    private static async Task<(string Verifier, string Code, string Nonce, JsonObject Body, HttpResponseMessage Response)>
        NavigateTokenNonceChallengeAsync(
            HttpClient client,
            DiscoveryDocument discovery,
            DPoPProofGenerator proofKey)
    {
        var (verifier, challenge) = GeneratePkcePair();
        var parResponse = await PushAuthorizationRequestAsync(client, discovery, BuildParForm(challenge));
        var requestUri = parResponse[PushedAuthorizationResponse.Parameters.RequestUri]!.GetValue<string>();
        var code = await AuthorizeAndExtractCodeAsync(client, discovery, new Dictionary<string, string>
        {
            [AuthorizationRequest.Parameters.ClientId] = TestConstants.DPoPRequiredClientId,
            [AuthorizationRequest.Parameters.RequestUri] = requestUri,
        });

        var proofWithoutNonce = proofKey.BuildProof(HttpMethods.Post, discovery.TokenEndpoint);
        var response = await SendTokenAsync(client, discovery, code, verifier, proofWithoutNonce);
        var raw = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        var body = JsonNode.Parse(raw)!.AsObject();
        var nonce = response.Headers.TryGetValues(HttpRequestHeaders.DPoPNonce, out var values)
            ? values.First()
            : string.Empty;
        return (verifier, code, nonce, body, response);
    }

    private static async Task<JsonObject> ObtainDPoPBoundTokenViaNonceFlowAsync(
        HttpClient client,
        DiscoveryDocument discovery,
        DPoPProofGenerator proofKey)
    {
        var (verifier, code, nonce, _, _) = await NavigateTokenNonceChallengeAsync(client, discovery, proofKey);

        var proofWithNonce = proofKey.BuildProof(HttpMethods.Post, discovery.TokenEndpoint, nonce: nonce);
        var response = await SendTokenAsync(client, discovery, code, verifier, proofWithNonce);
        var raw = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.True(response.IsSuccessStatusCode,
            $"/token retry failed: {(int)response.StatusCode} {raw}");
        return JsonNode.Parse(raw)!.AsObject();
    }

    private static Dictionary<string, string> BuildParForm(string challenge) => new()
    {
        [AuthorizationRequest.Parameters.ClientId] = TestConstants.DPoPRequiredClientId,
        [ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret,
        [AuthorizationRequest.Parameters.ResponseType] = ResponseTypes.Code,
        [AuthorizationRequest.Parameters.RedirectUri] = TestConstants.RedirectUri,
        [AuthorizationRequest.Parameters.Scope] = Scopes.OpenId,
        [AuthorizationRequest.Parameters.State] = Guid.NewGuid().ToString("N"),
        [AuthorizationRequest.Parameters.Nonce] = Guid.NewGuid().ToString("N"),
        [AuthorizationRequest.Parameters.CodeChallenge] = challenge,
        [AuthorizationRequest.Parameters.CodeChallengeMethod] = CodeChallengeMethods.S256,
    };

    private static async Task<HttpResponseMessage> SendTokenAsync(
        HttpClient client, DiscoveryDocument discovery, string code, string verifier, string proofJwt)
    {
        var form = new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.AuthorizationCode,
            [TokenRequest.Parameters.Code] = code,
            [TokenRequest.Parameters.RedirectUri] = TestConstants.RedirectUri,
            [TokenRequest.Parameters.CodeVerifier] = verifier,
            [ClientRequest.Parameters.ClientId] = TestConstants.DPoPRequiredClientId,
            [ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret,
        };
        return await FormPostHelpers.PostFormAsync(client, discovery.TokenEndpoint, form, proofJwt);
    }

    private async Task<HttpResponseMessage> SendUserInfoWithoutNonceAsync()
    {
        using var proofKey = new DPoPProofGenerator();
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var accessToken = (await ObtainDPoPBoundTokenViaNonceFlowAsync(client, discovery, proofKey))
            [TokenResponse.Parameters.AccessToken]!.GetValue<string>();

        var proofWithoutNonce = proofKey.BuildProof(
            HttpMethods.Get, discovery.UserInfoEndpoint!, accessToken: accessToken);
        return await SendUserInfoAsync(client, discovery, accessToken, proofWithoutNonce);
    }

    private static async Task<HttpResponseMessage> SendUserInfoAsync(
        HttpClient client, DiscoveryDocument discovery, string accessToken, string proofJwt)
    {
        Assert.NotNull(discovery.UserInfoEndpoint);
        using var request = new HttpRequestMessage(HttpMethod.Get, discovery.UserInfoEndpoint);
        request.Headers.Authorization = new AuthenticationHeaderValue(TokenTypes.DPoP, accessToken);
        request.WithDPoPHeader(proofJwt);
        return await client.SendAsync(request);
    }
}
