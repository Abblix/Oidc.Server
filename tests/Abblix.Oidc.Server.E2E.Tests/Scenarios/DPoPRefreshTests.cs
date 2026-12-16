// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using System.Text.Json.Nodes;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.Model;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Model;
using Microsoft.AspNetCore.Http;
using Xunit;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

public class DPoPRefreshTests(TestFactory factory) : DPoPTestBase(factory)
{
    [Fact]
    public async Task Refresh_with_same_dpop_key_yields_new_token_bound_to_same_jkt()
    {
        using var proofKey = new DPoPProofGenerator();
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        var refreshToken = await ObtainRefreshTokenBoundToAsync(
            client, discovery, TestConstants.DPoPOpportunisticClientId, proofKey);

        // Fresh proof (new jti, current iat) signed by the SAME keypair.
        var refreshProof = proofKey.BuildProof(HttpMethods.Post, discovery.TokenEndpoint);
        var refreshHttp = await SendRefreshAsync(
            client, discovery, refreshToken, TestConstants.DPoPOpportunisticClientId, refreshProof);

        var raw = await refreshHttp.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.True(refreshHttp.IsSuccessStatusCode,
            $"/token refresh failed: {(int)refreshHttp.StatusCode} {raw}");
        var refreshBody = JsonNode.Parse(raw)!.AsObject();
        AssertDPoPBound(refreshBody, expectedThumbprint: proofKey.Thumbprint);
    }

    [Fact]
    public async Task Confidential_client_can_rebind_to_new_dpop_key_on_refresh()
    {
        // RFC 9449 section 5: a confidential client's refresh token is not bound to the DPoP key, since client
        // authentication already sender-constrains it, so the key may rotate on refresh
        using var originalKey = new DPoPProofGenerator();
        using var rotatedKey = new DPoPProofGenerator();
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        var refreshToken = await ObtainRefreshTokenBoundToAsync(
            client, discovery, TestConstants.DPoPOpportunisticClientId, originalKey);

        // Refresh with a freshly rotated key - must succeed and the new access token
        // must be bound to the rotated key (not the original one).
        var rotatedProof = rotatedKey.BuildProof(HttpMethods.Post, discovery.TokenEndpoint);
        var refreshHttp = await SendRefreshAsync(
            client, discovery, refreshToken, TestConstants.DPoPOpportunisticClientId, rotatedProof);

        var raw = await refreshHttp.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.True(refreshHttp.IsSuccessStatusCode,
            $"/token refresh failed: {(int)refreshHttp.StatusCode} {raw}");
        var refreshBody = JsonNode.Parse(raw)!.AsObject();
        AssertDPoPBound(refreshBody, expectedThumbprint: rotatedKey.Thumbprint);
    }

    [Fact]
    public async Task Public_client_refresh_with_same_dpop_key_yields_new_token_bound_to_same_jkt()
    {
        // RFC 9449 section 5: a public client has no secret, so its refresh token stays bound to the key;
        // a proof at PAR commits dpop_jkt, which the code restores and the refresh token keeps
        using var proofKey = new DPoPProofGenerator();
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        var parProof = proofKey.BuildProof(HttpMethods.Post, discovery.PushedAuthorizationRequestEndpoint!);
        var refreshToken = await ObtainRefreshTokenBoundToAsync(
            client, discovery, TestConstants.DPoPPublicClientId, proofKey,
            parProof: parProof, clientSecret: null);

        var refreshProof = proofKey.BuildProof(HttpMethods.Post, discovery.TokenEndpoint);
        var refreshHttp = await SendRefreshAsync(
            client, discovery, refreshToken, TestConstants.DPoPPublicClientId, refreshProof, clientSecret: null);

        var raw = await refreshHttp.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.True(refreshHttp.IsSuccessStatusCode,
            $"/token refresh failed: {(int)refreshHttp.StatusCode} {raw}");
        var refreshBody = JsonNode.Parse(raw)!.AsObject();
        AssertDPoPBound(refreshBody, expectedThumbprint: proofKey.Thumbprint);
    }

    [Fact]
    public async Task Public_client_revokes_its_refresh_token_authenticating_with_none()
    {
        using var proofKey = new DPoPProofGenerator();
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        var refreshToken = await ObtainRefreshTokenBoundToAsync(
            client, discovery, TestConstants.DPoPPublicClientId, proofKey, clientSecret: null);

        var revocation = await FormPostHelpers.PostFormAsync(client, discovery.RevocationEndpoint!, new Dictionary<string, string>
        {
            [RevocationRequest.Parameters.Token] = refreshToken,
            [ClientRequest.Parameters.ClientId] = TestConstants.DPoPPublicClientId,
        });
        Assert.Equal(HttpStatusCode.OK, revocation.StatusCode);

        var refreshProof = proofKey.BuildProof(HttpMethods.Post, discovery.TokenEndpoint);
        var refreshHttp = await SendRefreshAsync(
            client, discovery, refreshToken, TestConstants.DPoPPublicClientId, refreshProof, clientSecret: null);
        Assert.Equal(HttpStatusCode.BadRequest, refreshHttp.StatusCode);
    }

    [Fact]
    public async Task Public_client_non_par_refresh_with_same_dpop_key_yields_new_token_bound_to_same_jkt()
    {
        // RFC 9449 section 5: a proof at /token alone binds the tokens, and without PAR the grant context holds
        // no thumbprint, so the refresh token's binding has to come from the live proof
        using var proofKey = new DPoPProofGenerator();
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        var refreshToken = await ObtainRefreshTokenBoundToAsync(
            client, discovery, TestConstants.DPoPPublicClientId, proofKey, clientSecret: null);

        var refreshProof = proofKey.BuildProof(HttpMethods.Post, discovery.TokenEndpoint);
        var refreshHttp = await SendRefreshAsync(
            client, discovery, refreshToken, TestConstants.DPoPPublicClientId, refreshProof, clientSecret: null);

        var raw = await refreshHttp.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.True(refreshHttp.IsSuccessStatusCode,
            $"/token refresh failed: {(int)refreshHttp.StatusCode} {raw}");
        AssertDPoPBound(JsonNode.Parse(raw)!.AsObject(), expectedThumbprint: proofKey.Thumbprint);
    }

    [Fact]
    public async Task Public_client_non_par_refresh_with_different_dpop_key_is_rejected_per_rfc9449_section5()
    {
        // Without PAR the grant context carries no thumbprint: a refresh token bound from it would accept
        // a rotated key, breaking RFC 9449 section 5
        using var originalKey = new DPoPProofGenerator();
        using var attackerKey = new DPoPProofGenerator();
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        var refreshToken = await ObtainRefreshTokenBoundToAsync(
            client, discovery, TestConstants.DPoPPublicClientId, originalKey, clientSecret: null);

        var attackerProof = attackerKey.BuildProof(HttpMethods.Post, discovery.TokenEndpoint);
        var refreshHttp = await SendRefreshAsync(
            client, discovery, refreshToken, TestConstants.DPoPPublicClientId, attackerProof, clientSecret: null);

        Assert.Equal(HttpStatusCode.BadRequest, refreshHttp.StatusCode);
        var body = JsonNode.Parse(await refreshHttp.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))!.AsObject();
        Assert.Equal(ErrorCodes.InvalidDPoPProof, body[ErrorResponse.Parameters.Error]!.GetValue<string>());
    }

    [Fact]
    public async Task Public_client_refresh_with_different_dpop_key_is_rejected_per_rfc9449_section5()
    {
        // RFC 9449 section 5: a public client MUST refresh with the key that obtained the token, its only tie
        // to the grant; the proof at PAR commits it
        using var originalKey = new DPoPProofGenerator();
        using var attackerKey = new DPoPProofGenerator();
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        var parProof = originalKey.BuildProof(HttpMethods.Post, discovery.PushedAuthorizationRequestEndpoint!);
        var refreshToken = await ObtainRefreshTokenBoundToAsync(
            client, discovery, TestConstants.DPoPPublicClientId, originalKey,
            parProof: parProof, clientSecret: null);

        var attackerProof = attackerKey.BuildProof(HttpMethods.Post, discovery.TokenEndpoint);
        var refreshHttp = await SendRefreshAsync(
            client, discovery, refreshToken, TestConstants.DPoPPublicClientId, attackerProof, clientSecret: null);

        Assert.Equal(HttpStatusCode.BadRequest, refreshHttp.StatusCode);
        var body = JsonNode.Parse(await refreshHttp.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))!.AsObject();
        Assert.Equal(ErrorCodes.InvalidDPoPProof, body[ErrorResponse.Parameters.Error]!.GetValue<string>());
    }

    private static async Task<string> ObtainRefreshTokenBoundToAsync(
        HttpClient client,
        DiscoveryDocument discovery,
        string clientId,
        DPoPProofGenerator proofKey,
        string? parProof = null,
        string? clientSecret = TestConstants.ConfidentialClientSecret)
    {
        var initial = await DriveParAuthorizeTokenAsync(
            client, discovery,
            clientId: clientId,
            parProof: parProof,
            tokenProof: proofKey.BuildProof(HttpMethods.Post, discovery.TokenEndpoint),
            scope: $"{Scopes.OpenId} {Scopes.OfflineAccess}",
            clientSecret: clientSecret);

        AssertDPoPBound(initial, expectedThumbprint: proofKey.Thumbprint);
        return initial[TokenResponse.Parameters.RefreshToken]!.GetValue<string>();
    }

    private static async Task<HttpResponseMessage> SendRefreshAsync(
        HttpClient client,
        DiscoveryDocument discovery,
        string refreshToken,
        string clientId,
        string proofJwt,
        string? clientSecret = TestConstants.ConfidentialClientSecret)
    {
        var form = new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.RefreshToken,
            [TokenRequest.Parameters.RefreshToken] = refreshToken,
            [ClientRequest.Parameters.ClientId] = clientId,
        };
        if (clientSecret is not null)
            form[ClientRequest.Parameters.ClientSecret] = clientSecret;
        return await FormPostHelpers.PostFormAsync(client, discovery.TokenEndpoint, form, proofJwt);
    }
}
