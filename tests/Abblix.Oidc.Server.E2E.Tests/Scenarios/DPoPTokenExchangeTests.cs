// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using System.Text.Json.Nodes;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.Model;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Model;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Xunit;
using ResponseParameters = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

/// <summary>
/// A DPoP-bound token (RFC 9449) is exchanged by the client it was issued to with a proof of the key it is bound to.
/// </summary>
public class DPoPTokenExchangeTests(TestFactory factory) : DPoPTestBase(factory)
{
    private const string BrokerClientId = "e2e-dpop-broker";

    public enum ProofKey { None, Another, Same }

    [Theory]
    [InlineData(TokenExchangeTokenTypes.AccessToken, ProofKey.None, false)]
    [InlineData(TokenExchangeTokenTypes.AccessToken, ProofKey.Another, false)]
    [InlineData(TokenExchangeTokenTypes.AccessToken, ProofKey.Same, true)]
    [InlineData(TokenExchangeTokenTypes.Jwt, ProofKey.None, false)]
    [InlineData(TokenExchangeTokenTypes.RefreshToken, ProofKey.None, false)]
    [InlineData(TokenExchangeTokenTypes.RefreshToken, ProofKey.Another, false)]
    [InlineData(TokenExchangeTokenTypes.RefreshToken, ProofKey.Same, true)]
    public async Task ABoundToken_IsExchangedWithItsOwnKey(string tokenType, ProofKey presented, bool exchanged)
    {
        using var key = new DPoPProofGenerator();
        using var anotherKey = new DPoPProofGenerator();
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        // Only a public client's refresh token is bound to the key (RFC 9449 section 5)
        var refresh = tokenType == TokenExchangeTokenTypes.RefreshToken;
        var clientId = refresh ? TestConstants.DPoPPublicClientId : TestConstants.DPoPOpportunisticClientId;
        var tokens = await ObtainAsync(client, discovery, clientId, key);
        var subjectToken = tokens[refresh ? "refresh_token" : "access_token"]!.GetValue<string>();

        var proof = presented switch
        {
            ProofKey.Same => key.BuildProof(HttpMethods.Post, discovery.TokenEndpoint),
            ProofKey.Another => anotherKey.BuildProof(HttpMethods.Post, discovery.TokenEndpoint),
            _ => null,
        };
        using var response = await ExchangeAsync(client, discovery, clientId, subjectToken, tokenType, proof);

        var body = await ReadAsync(response, exchanged ? HttpStatusCode.OK : HttpStatusCode.BadRequest);
        if (exchanged)
        {
            AssertDPoPBound(body, key.Thumbprint);
        }
        else
        {
            Assert.Equal(ErrorCodes.InvalidDPoPProof, body[ResponseParameters.Error]!.GetValue<string>());
        }
    }

    /// <summary>
    /// A broker or a resource server never held the key, so its permission to exchange other clients' tokens decides.
    /// </summary>
    [Fact]
    public async Task ABoundAccessTokenOfAnotherClient_IsExchangedByABroker_WithoutTheKey()
    {
        using var key = new DPoPProofGenerator();
        await using var host = Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
            services.PostConfigure<OidcOptions>(options =>
            {
                var template = options.Clients.Single(c => c.ClientId == TestConstants.DPoPOpportunisticClientId);
                options.Clients =
                [
                    .. options.Clients,
                    template with { ClientId = BrokerClientId, AllowCrossClientSubjectTokenExchange = true },
                ];
            })));
        var client = host.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = TestServerAddress.BaseAddress,
        });
        var discovery = await FetchDiscoveryAsync(client);
        var tokens = await ObtainAsync(client, discovery, TestConstants.DPoPOpportunisticClientId, key);

        using var response = await ExchangeAsync(
            client, discovery, BrokerClientId, tokens[UserInfoRequest.Parameters.AccessToken]!.GetValue<string>(),
            TokenExchangeTokenTypes.AccessToken, proof: null);

        AssertBearer(await ReadAsync(response, HttpStatusCode.OK));
    }

    private static async Task<JsonObject> ObtainAsync(
        HttpClient client, DiscoveryDocument discovery, string clientId, DPoPProofGenerator key)
    {
        var tokens = await DriveParAuthorizeTokenAsync(
            client, discovery, clientId, parProof: null,
            tokenProof: key.BuildProof(HttpMethods.Post, discovery.TokenEndpoint),
            scope: $"{Scopes.OpenId} {Scopes.OfflineAccess}",
            clientSecret: SecretOf(clientId));
        AssertDPoPBound(tokens, key.Thumbprint);
        return tokens;
    }

    private static string? SecretOf(string clientId)
        => clientId == TestConstants.DPoPPublicClientId ? null : TestConstants.ConfidentialClientSecret;

    private static Task<HttpResponseMessage> ExchangeAsync(
        HttpClient client,
        DiscoveryDocument discovery,
        string clientId,
        string subjectToken,
        string subjectTokenType,
        string? proof)
    {
        var form = new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.TokenExchange,
            [TokenRequest.Parameters.SubjectToken] = subjectToken,
            [TokenRequest.Parameters.SubjectTokenType] = subjectTokenType,
            [ClientRequest.Parameters.ClientId] = clientId,
        };
        if (SecretOf(clientId) is { } secret)
        {
            form[ClientRequest.Parameters.ClientSecret] = secret;
        }

        return FormPostHelpers.PostFormAsync(client, discovery.TokenEndpoint, form, proof);
    }

    private static async Task<JsonObject> ReadAsync(HttpResponseMessage response, HttpStatusCode expected)
    {
        var body = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.True(response.StatusCode == expected, $"{(int)response.StatusCode} {body}");
        return JsonNode.Parse(body)!.AsObject();
    }
}
