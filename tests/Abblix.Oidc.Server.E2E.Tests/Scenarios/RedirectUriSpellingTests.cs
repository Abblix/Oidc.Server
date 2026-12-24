// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Model;
using Xunit;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

/// <summary>
/// RFC 9700 section 4.1.3 has a redirect URI compared as written (RFC 3986 section 6.2.1): with the registered ones at
/// the authorization endpoint, and with the one of the authorization request at the token endpoint.
/// </summary>
public class RedirectUriSpellingTests(TestFactory factory) : TestBase(factory)
{
    public static TheoryData<string> OtherSpellings =>
    [
        "https://CLIENT.example.com/cb",
        "https://client.example.com:443/cb",
        "https://client.example.com/%63b",
        "https://someone@client.example.com/cb",
        TestConstants.RedirectUri + "#part",
    ];

    [Theory]
    [MemberData(nameof(OtherSpellings))]
    public async Task An_authorization_request_spelling_the_redirect_uri_otherwise_is_answered_here(string redirectUri)
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var (_, challenge) = GeneratePkcePair();
        var parameters = CodeFlowParameters(TestConstants.ConfidentialClientId, challenge);
        parameters[AuthorizationRequest.Parameters.RedirectUri] = redirectUri;

        using var response = await client.GetAsync(
            QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, parameters), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Null(response.Headers.Location);
        Assert.Equal(ErrorCodes.InvalidRequest, await ErrorResponseReader.ErrorCodeOf(response));
    }

    [Theory]
    [MemberData(nameof(OtherSpellings))]
    public async Task A_code_is_redeemed_only_with_the_redirect_uri_as_its_request_spelled_it(string redirectUri)
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var (verifier, challenge) = GeneratePkcePair();
        var code = await AuthorizeAndExtractCodeAsync(
            client, discovery, CodeFlowParameters(TestConstants.ConfidentialClientId, challenge));

        using var refused = await RedeemAsync(redirectUri);
        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(ErrorCodes.InvalidGrant, await ErrorResponseReader.ErrorCodeOf(refused));

        using var granted = await RedeemAsync(TestConstants.RedirectUri);
        Assert.Equal(HttpStatusCode.OK, granted.StatusCode);

        Task<HttpResponseMessage> RedeemAsync(string sent) => FormPostHelpers.PostFormAsync(
            client,
            discovery.TokenEndpoint,
            new Dictionary<string, string>
            {
                [TokenRequest.Parameters.GrantType] = GrantTypes.AuthorizationCode,
                [TokenRequest.Parameters.Code] = code,
                [TokenRequest.Parameters.RedirectUri] = sent,
                [TokenRequest.Parameters.CodeVerifier] = verifier,
                [ClientRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
                [ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret,
            });
    }
}
