// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Microsoft.AspNetCore.Http;
using Xunit;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

public class DPoPTests(TestFactory factory) : DPoPTestBase(factory)
{
    [Fact]
    public async Task Opportunistic_client_with_proof_at_token_endpoint_gets_dpop_bound_access_token()
    {
        using var proofKey = new DPoPProofGenerator();
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        var tokenResponse = await DriveParAuthorizeTokenAsync(
            client,
            discovery,
            clientId: TestConstants.DPoPOpportunisticClientId,
            parProof: null,
            tokenProof: proofKey.BuildProof(HttpMethods.Post, discovery.TokenEndpoint));

        AssertDPoPBound(tokenResponse, expectedThumbprint: proofKey.Thumbprint);
    }

    [Fact]
    public async Task Opportunistic_client_without_proof_gets_bearer_access_token()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        var tokenResponse = await DriveParAuthorizeTokenAsync(
            client,
            discovery,
            clientId: TestConstants.DPoPOpportunisticClientId,
            parProof: null,
            tokenProof: null);

        AssertBearer(tokenResponse);
    }

    [Fact]
    public async Task Required_client_with_valid_proof_gets_dpop_bound_access_token()
    {
        using var proofKey = new DPoPProofGenerator();
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        var tokenResponse = await DriveParAuthorizeTokenAsync(
            client,
            discovery,
            clientId: TestConstants.DPoPRequiredClientId,
            parProof: null,
            tokenProof: proofKey.BuildProof(HttpMethods.Post, discovery.TokenEndpoint));

        AssertDPoPBound(tokenResponse, expectedThumbprint: proofKey.Thumbprint);
    }

    [Fact]
    public async Task Required_client_without_proof_is_rejected_with_invalid_dpop_proof()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        var tokenError = await DriveParAuthorizeTokenExpectingErrorAsync(
            client,
            discovery,
            clientId: TestConstants.DPoPRequiredClientId,
            parProof: null,
            tokenProof: null);

        Assert.Equal(ErrorCodes.InvalidDPoPProof, tokenError);
    }

    [Fact]
    public async Task Proof_at_par_commits_dpop_jkt_and_matching_proof_at_token_succeeds()
    {
        using var proofKey = new DPoPProofGenerator();
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        var parProof = proofKey.BuildProof(HttpMethods.Post, discovery.PushedAuthorizationRequestEndpoint!);
        var tokenProof = proofKey.BuildProof(HttpMethods.Post, discovery.TokenEndpoint);

        var tokenResponse = await DriveParAuthorizeTokenAsync(
            client,
            discovery,
            clientId: TestConstants.DPoPOpportunisticClientId,
            parProof: parProof,
            tokenProof: tokenProof);

        AssertDPoPBound(tokenResponse, expectedThumbprint: proofKey.Thumbprint);
    }

    [Fact]
    public async Task Proof_at_par_followed_by_different_key_at_token_is_rejected()
    {
        // RFC 9449 section 10: dpop_jkt committed at PAR pins which key the token endpoint
        // must see; a different key proves the auth code was hijacked by another client.
        using var parKey = new DPoPProofGenerator();
        using var tokenKey = new DPoPProofGenerator();
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        var parProof = parKey.BuildProof(HttpMethods.Post, discovery.PushedAuthorizationRequestEndpoint!);
        var tokenProof = tokenKey.BuildProof(HttpMethods.Post, discovery.TokenEndpoint);

        var tokenError = await DriveParAuthorizeTokenExpectingErrorAsync(
            client,
            discovery,
            clientId: TestConstants.DPoPOpportunisticClientId,
            parProof: parProof,
            tokenProof: tokenProof);

        Assert.Equal(ErrorCodes.InvalidDPoPProof, tokenError);
    }

    [Fact]
    public async Task Carry_over_committed_at_par_but_no_proof_at_token_is_rejected()
    {
        // RFC 9449 section 10: a key committed at PAR binds unconditionally, so even an opportunistic
        // client is refused at /token without a proof
        using var parKey = new DPoPProofGenerator();
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        var parProof = parKey.BuildProof(HttpMethods.Post, discovery.PushedAuthorizationRequestEndpoint!);

        var tokenError = await DriveParAuthorizeTokenExpectingErrorAsync(
            client,
            discovery,
            clientId: TestConstants.DPoPOpportunisticClientId,
            parProof: parProof,
            tokenProof: null);

        Assert.Equal(ErrorCodes.InvalidDPoPProof, tokenError);
    }

    [Fact]
    public async Task Same_proof_jwt_presented_twice_is_rejected_on_the_second_attempt()
    {
        using var proofKey = new DPoPProofGenerator();
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        // One proof across two flows: its cached jti trips the replay cache whatever else the request changes
        var sharedProof = proofKey.BuildProof(HttpMethods.Post, discovery.TokenEndpoint);

        var firstResponse = await DriveParAuthorizeTokenAsync(
            client,
            discovery,
            clientId: TestConstants.DPoPOpportunisticClientId,
            parProof: null,
            tokenProof: sharedProof);
        AssertDPoPBound(firstResponse, expectedThumbprint: proofKey.Thumbprint);

        var secondError = await DriveParAuthorizeTokenExpectingErrorAsync(
            client,
            discovery,
            clientId: TestConstants.DPoPOpportunisticClientId,
            parProof: null,
            tokenProof: sharedProof);
        Assert.Equal(ErrorCodes.InvalidDPoPProof, secondError);
    }

    [Fact]
    public async Task Token_endpoint_rejects_proof_whose_htm_does_not_match_the_request_method()
    {
        // RFC 9449 section 4.3 step 8: htm MUST match the HTTP method, here GET claimed on a POST
        using var proofKey = new DPoPProofGenerator();
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        var proofForWrongMethod = proofKey.BuildProof(HttpMethods.Get, discovery.TokenEndpoint);

        var error = await DriveParAuthorizeTokenExpectingErrorAsync(
            client, discovery,
            clientId: TestConstants.DPoPOpportunisticClientId,
            parProof: null,
            tokenProof: proofForWrongMethod);

        Assert.Equal(ErrorCodes.InvalidDPoPProof, error);
    }

    [Fact]
    public async Task Token_endpoint_rejects_proof_with_corrupted_signature()
    {
        // RFC 9449 section 4.3 step 6: the signature MUST verify
        using var proofKey = new DPoPProofGenerator();
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        var validProof = proofKey.BuildProof(HttpMethods.Post, discovery.TokenEndpoint);
        var corrupted = CorruptSignatureSegment(validProof);

        var error = await DriveParAuthorizeTokenExpectingErrorAsync(
            client, discovery,
            clientId: TestConstants.DPoPOpportunisticClientId,
            parProof: null,
            tokenProof: corrupted);

        Assert.Equal(ErrorCodes.InvalidDPoPProof, error);
    }

    [Fact]
    public async Task Discovery_exposes_dpop_signing_alg_values_supported()
    {
        var discovery = await FetchDiscoveryAsync(CreateClient());

        Assert.NotNull(discovery.DPoPSigningAlgValuesSupported);
        // RFC 9449 section 4.2 alg whitelist (no HMAC, no none); the AS advertises an asymmetric
        // subset. We pin a few canonical values; full enumeration is a unit-test concern.
        Assert.Contains(SigningAlgorithms.ES256, discovery.DPoPSigningAlgValuesSupported);
        Assert.Contains(SigningAlgorithms.RS256, discovery.DPoPSigningAlgValuesSupported);
        Assert.Contains(SigningAlgorithms.PS256, discovery.DPoPSigningAlgValuesSupported);
        Assert.DoesNotContain(SigningAlgorithms.HS256, discovery.DPoPSigningAlgValuesSupported);
        Assert.DoesNotContain(SigningAlgorithms.None, discovery.DPoPSigningAlgValuesSupported);
    }

    // Only the bytes signature verification reads change, so the failure comes from the crypto check
    // and not from a structural pre-screen
    private static string CorruptSignatureSegment(string proofJws)
    {
        var parts = proofJws.Split('.');
        Assert.Equal(3, parts.Length);
        var sig = parts[2];
        var firstChar = sig[0];
        // Swap with a different valid base64url character to keep the JWS parseable.
        parts[2] = (firstChar == 'A' ? 'B' : 'A') + sig[1..];
        return string.Join('.', parts);
    }
}
