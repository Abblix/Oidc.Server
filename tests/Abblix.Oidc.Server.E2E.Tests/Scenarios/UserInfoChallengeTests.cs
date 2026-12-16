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
using HttpRequestHeaders = Abblix.Oidc.Server.Common.Constants.HttpRequestHeaders;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

// RFC 9449 section 7.2 says which challenge carries the error. Every row reads both, since a refusal stamped with no
// scheme puts the error on both and only the challenge that must not carry it tells that apart.
public class UserInfoChallengeTests(TestFactory factory) : DPoPTestBase(factory)
{
    private const string Error = "error";
    private const string ErrorDescription = "error_description";
    private const string Scope = "scope";
    private const string Algorithms = "algs";
    private const string Realm = "realm";

    // RFC 6750 section 3.1, RFC 9449 section 7.2 Figure 17: bare challenges, DPoP still naming its algorithms
    [Fact]
    public async Task A_request_without_credentials_gets_bare_challenges()
    {
        var (client, discovery) = await EndpointAsync();

        using var request = new HttpRequestMessage(HttpMethod.Get, discovery.UserInfoEndpoint);
        var response = await client.SendAsync(request, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        AssertChallenges(response, discovery);
    }

    // RFC 9449 section 7.2, Figure 18
    [Fact]
    public async Task A_bearer_header_failure_carries_the_error_on_the_bearer_challenge()
    {
        var (client, discovery) = await EndpointAsync();

        var response = await SendAsync(client, discovery, TokenTypes.Bearer, "INVALID_TOKEN", proof: null);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        AssertChallenges(response, discovery, bearerError: ErrorCodes.InvalidToken);
    }

    // RFC 6750 section 2.2 sends a bearer token in the body, so refusing that access_token is a Bearer failure.
    [Fact]
    public async Task A_bearer_token_in_the_body_failure_carries_the_error_on_the_bearer_challenge()
    {
        var (client, discovery) = await EndpointAsync();

        using var request = new HttpRequestMessage(HttpMethod.Post, discovery.UserInfoEndpoint)
        {
            Content = new FormUrlEncodedContent(
                new Dictionary<string, string> { [UserInfoRequest.Parameters.AccessToken] = "INVALID_TOKEN" }),
        };
        var response = await client.SendAsync(request, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        AssertChallenges(response, discovery, bearerError: ErrorCodes.InvalidToken);
    }

    [Fact]
    public async Task A_dpop_failure_carries_the_error_on_the_dpop_challenge()
    {
        using var bindingKey = new DPoPProofGenerator();
        using var attackerKey = new DPoPProofGenerator();
        var (client, discovery) = await EndpointAsync();
        var accessToken = await ObtainBoundTokenAsync(client, discovery, bindingKey);

        var proof = attackerKey.BuildProof(HttpMethods.Get, discovery.UserInfoEndpoint!, accessToken: accessToken);
        var response = await SendAsync(client, discovery, TokenTypes.DPoP, accessToken, proof);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        AssertChallenges(response, discovery, dpopError: ErrorCodes.InvalidDPoPProof);
    }

    // RFC 9449 section 7.2: the resource "MUST reject a DPoP-bound access token received as a bearer token".
    [Fact]
    public async Task A_bound_token_sent_as_bearer_carries_the_error_on_the_bearer_challenge()
    {
        using var proofKey = new DPoPProofGenerator();
        var (client, discovery) = await EndpointAsync();
        var accessToken = await ObtainBoundTokenAsync(client, discovery, proofKey);

        var response = await SendAsync(client, discovery, TokenTypes.Bearer, accessToken, proof: null);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        AssertChallenges(response, discovery, bearerError: ErrorCodes.InvalidToken);
    }

    // RFC 6750 section 3.1: insufficient_scope "MAY include the "scope" attribute", which for UserInfo is openid.
    [Fact]
    public async Task A_token_without_openid_names_the_scope_on_the_bearer_challenge()
    {
        var (client, discovery) = await EndpointAsync();
        var tokenResponse = await DriveParAuthorizeTokenAsync(
            client, discovery,
            clientId: TestConstants.DPoPOpportunisticClientId,
            parProof: null, tokenProof: null,
            scope: Scopes.Profile);
        var accessToken = tokenResponse[TokenResponse.Parameters.AccessToken]!.GetValue<string>();

        var response = await SendAsync(client, discovery, TokenTypes.Bearer, accessToken, proof: null);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        AssertChallenges(response, discovery, bearerError: ErrorCodes.InsufficientScope, bearerScope: Scopes.OpenId);
    }

    // RFC 9449 section 7.2: a DPoP header beside an access_token parameter leaves the mechanism unestablished.
    [Fact]
    public async Task Two_schemes_at_once_carry_the_error_on_both_challenges()
    {
        var (client, discovery) = await EndpointAsync();

        using var request = new HttpRequestMessage(HttpMethod.Post, discovery.UserInfoEndpoint)
        {
            Content = new FormUrlEncodedContent(
                new Dictionary<string, string> { [UserInfoRequest.Parameters.AccessToken] = "TOKEN" }),
        };
        request.Headers.Authorization = new AuthenticationHeaderValue(TokenTypes.DPoP, "TOKEN");
        var response = await client.SendAsync(request, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        AssertChallenges(response, discovery, dpopError: ErrorCodes.InvalidRequest, bearerError: ErrorCodes.InvalidRequest);
    }

    // RFC 9449 Figure 19: a doubled Authorization header leaves the mechanism ambiguous, so both carry invalid_request.
    [Theory]
    [InlineData(TokenTypes.Bearer, TokenTypes.DPoP, false)]
    [InlineData(TokenTypes.Bearer, TokenTypes.Bearer, false)]
    [InlineData(TokenTypes.Bearer, TokenTypes.DPoP, true)]
    [InlineData(TokenTypes.Bearer, TokenTypes.Bearer, true)]
    public async Task Two_authorization_lines_carry_the_error_on_both_challenges(
        string first, string second, bool tokenInBody)
    {
        var (client, discovery) = await EndpointAsync();

        using var request = new HttpRequestMessage(tokenInBody ? HttpMethod.Post : HttpMethod.Get, discovery.UserInfoEndpoint);
        if (tokenInBody)
        {
            request.Content = new FormUrlEncodedContent(
                new Dictionary<string, string> { [UserInfoRequest.Parameters.AccessToken] = "TOKEN" });
        }

        Assert.True(request.Headers.TryAddWithoutValidation(
            HttpRequestHeaders.Authorization, [$"{first} TOKEN", $"{second} TOKEN"]));
        var response = await client.SendAsync(request, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        AssertChallenges(response, discovery, dpopError: ErrorCodes.InvalidRequest, bearerError: ErrorCodes.InvalidRequest);
    }

    private static void AssertChallenges(
        HttpResponseMessage response,
        DiscoveryDocument discovery,
        string? dpopError = null,
        string? bearerError = null,
        string? bearerScope = null)
    {
        var realm = (Realm, (string?)discovery.Issuer.OriginalString);
        var (dpop, bearer) = DualChallengeReader.Challenges(response);
        ChallengeAssert.Carries(dpop, TokenTypes.DPoP, [realm, (Algorithms, null), .. ErrorAttributes(dpopError)]);
        ChallengeAssert.Carries(
            bearer, TokenTypes.Bearer, [realm, .. ErrorAttributes(bearerError), .. ScopeAttribute(bearerScope)]);
    }

    private static (string Name, string? Value)[] ErrorAttributes(string? error)
        => error is null ? [] : [(Error, error), (ErrorDescription, null)];

    private static (string Name, string? Value)[] ScopeAttribute(string? scope)
        => scope is null ? [] : [(Scope, scope)];

    private async Task<(HttpClient Client, DiscoveryDocument Discovery)> EndpointAsync()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        Assert.NotNull(discovery.UserInfoEndpoint);
        return (client, discovery);
    }

    private static async Task<string> ObtainBoundTokenAsync(
        HttpClient client, DiscoveryDocument discovery, DPoPProofGenerator proofKey)
    {
        var tokenResponse = await DriveParAuthorizeTokenAsync(
            client, discovery,
            clientId: TestConstants.DPoPOpportunisticClientId,
            parProof: null, tokenProof: proofKey.BuildProof(HttpMethods.Post, discovery.TokenEndpoint));
        AssertDPoPBound(tokenResponse, expectedThumbprint: proofKey.Thumbprint);
        return tokenResponse[TokenResponse.Parameters.AccessToken]!.GetValue<string>();
    }

    private static async Task<HttpResponseMessage> SendAsync(
        HttpClient client, DiscoveryDocument discovery, string scheme, string accessToken, string? proof)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, discovery.UserInfoEndpoint);
        request.Headers.Authorization = new AuthenticationHeaderValue(scheme, accessToken);
        if (proof is not null)
            request.WithDPoPHeader(proof);
        return await client.SendAsync(request, TestContext.Current.CancellationToken);
    }
}
