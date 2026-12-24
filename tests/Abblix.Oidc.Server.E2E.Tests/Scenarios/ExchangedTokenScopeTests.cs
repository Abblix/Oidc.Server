// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using System.Text.Json.Nodes;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.Model;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Model;
using Microsoft.AspNetCore.Mvc.Testing;
using Xunit;
using ResponseParameters = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

/// <summary>
/// An exchanged token carries no scope its subject_token does not, an empty scope included. An ID token states no scope
/// and sets no bound.
/// </summary>
public class ExchangedTokenScopeTests(TestFactory factory) : TestBase(factory)
{
    [Theory]
    [InlineData(null, TokenExchangeTokenTypes.AccessToken, null)]
    [InlineData(null, TokenExchangeTokenTypes.Jwt, null)]
    [InlineData(Scopes.OpenId, TokenExchangeTokenTypes.AccessToken, Scopes.OpenId)]
    [InlineData(Scopes.OpenId, TokenExchangeTokenTypes.IdToken, $"{Scopes.OpenId} {Scopes.Email}")]
    public async Task RequestedScope_IsBoundedByTheSubjectToken(string? granted, string subjectTokenType, string? expected)
    {
        // The client uses the session at logout, so its id_token names the session and can be exchanged at all
        await using var host = Factory.WithSessionLogout();
        var client = host.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = TestServerAddress.BaseAddress,
        });
        var discovery = await FetchDiscoveryAsync(client);
        var tokens = await AuthorizeAsync(client, discovery, granted);
        var subjectToken = tokens[subjectTokenType == TokenExchangeTokenTypes.IdToken ? "id_token" : "access_token"];

        using var response = await FormPostHelpers.PostFormAsync(client, discovery.TokenEndpoint, new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.TokenExchange,
            [TokenRequest.Parameters.SubjectToken] = subjectToken!.GetValue<string>(),
            [TokenRequest.Parameters.SubjectTokenType] = subjectTokenType,
            [TokenRequest.Parameters.Scope] = $"{Scopes.OpenId} {Scopes.Email}",
            [ClientRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
            [ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret,
        });
        var raw = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        var body = JsonNode.Parse(raw)!.AsObject();

        if (expected is null)
        {
            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
            Assert.Equal(ErrorCodes.InvalidScope, body[ResponseParameters.Error]!.GetValue<string>());
            return;
        }

        Assert.True(response.IsSuccessStatusCode, raw);
        var payload = DecodeJwtPayload(body[UserInfoRequest.Parameters.AccessToken]!.GetValue<string>());
        Assert.Equal(expected, payload[IanaClaimTypes.Scope]!.GetValue<string>());
    }

    /// <summary>
    /// Runs the authorization code flow for a resource, asking for <paramref name="scope"/> when one is given.
    /// </summary>
    private static async Task<JsonObject> AuthorizeAsync(HttpClient client, DiscoveryDocument discovery, string? scope)
    {
        var (verifier, challenge) = GeneratePkcePair();
        var parameters = new Dictionary<string, string>
        {
            [AuthorizationRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
            [AuthorizationRequest.Parameters.ResponseType] = ResponseTypes.Code,
            [AuthorizationRequest.Parameters.RedirectUri] = TestConstants.RedirectUri,
            [AuthorizationRequest.Parameters.Resource] = TestConstants.ApiResource,
            [AuthorizationRequest.Parameters.CodeChallenge] = challenge,
            [AuthorizationRequest.Parameters.CodeChallengeMethod] = CodeChallengeMethods.S256,
        };
        if (scope is not null)
        {
            parameters[AuthorizationRequest.Parameters.Scope] = scope;
        }

        return await ExchangeCodeForTokensAsync(client, discovery, new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.AuthorizationCode,
            [TokenRequest.Parameters.Code] = await AuthorizeAndExtractCodeAsync(client, discovery, parameters),
            [TokenRequest.Parameters.CodeVerifier] = verifier,
            [TokenRequest.Parameters.RedirectUri] = TestConstants.RedirectUri,
            [ClientRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
            [ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret,
        });
    }
}
