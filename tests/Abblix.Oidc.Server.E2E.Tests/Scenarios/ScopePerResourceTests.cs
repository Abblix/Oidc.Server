// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Text.Json.Nodes;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.Model;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Model;
using Xunit;
using ResponseParameters = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

// RFC 8707 section 2.2: the server "should downscope the scope value associated with an access token to the value the
// respective resource is able to process".
public class ScopePerResourceTests(TestFactory factory) : TestBase(factory)
{
    [Fact]
    public async Task AnAccessToken_CarriesTheScopesOfTheResourcesItNames()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        string[] granted = [Scopes.OpenId, TestConstants.ApiScope, TestConstants.OtherApiScope];

        var both = await RedeemAsync(client, discovery, await AuthorizeBothAsync(client, discovery, TestConstants.ConfidentialClientId, granted), null);
        var one = await RedeemAsync(
            client,
            discovery,
            await AuthorizeBothAsync(client, discovery, TestConstants.ConfidentialClientId, granted),
            TestConstants.ApiResource);

        AssertAddressed(both, [TestConstants.ApiResource, TestConstants.OtherApiResource], granted);
        AssertAddressed(one, [TestConstants.ApiResource], [Scopes.OpenId, TestConstants.ApiScope]);
    }

    private static async Task<(string Code, string Verifier)> AuthorizeBothAsync(
        HttpClient client,
        DiscoveryDocument discovery,
        string clientId,
        string[] scope)
    {
        var (verifier, challenge) = GeneratePkcePair();
        var code = await AuthorizeAndExtractFromCallbackAsync(
            client,
            discovery,
            [
                .. CodeFlowParameters(clientId, challenge)
                    .Where(parameter => parameter.Key != AuthorizationRequest.Parameters.Scope),
                new(AuthorizationRequest.Parameters.Scope, string.Join(' ', scope)),
                new(AuthorizationRequest.Parameters.Resource, TestConstants.ApiResource),
                new(AuthorizationRequest.Parameters.Resource, TestConstants.OtherApiResource),
            ],
            ResponseParameters.Code);
        return (code, verifier);
    }

    // A client held to one resource per token: a request naming none is invalid_target and must not spend the code.
    [Fact]
    public async Task AClientHeldToOneResource_GetsATokenForEachResourceItNames()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        string[] granted = [Scopes.OpenId, TestConstants.ApiScope, TestConstants.OtherApiScope];
        var first = await AuthorizeBothAsync(client, discovery, TestConstants.SingleResourceClientId, granted);
        var second = await AuthorizeBothAsync(client, discovery, TestConstants.SingleResourceClientId, granted);

        using var refused = await FormPostHelpers.PostFormAsync(
            client,
            discovery.TokenEndpoint,
            RedeemForm(TestConstants.SingleResourceClientId, first, null));
        var refusal = JsonNode.Parse(await refused.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))!;
        var orders = await ExchangeCodeForTokensAsync(
            client,
            discovery,
            RedeemForm(TestConstants.SingleResourceClientId, first, TestConstants.ApiResource));
        var payments = await ExchangeCodeForTokensAsync(
            client,
            discovery,
            RedeemForm(TestConstants.SingleResourceClientId, second, TestConstants.OtherApiResource));

        Assert.Equal(ErrorCodes.InvalidTarget, refusal[ErrorResponse.Parameters.Error]?.GetValue<string>());
        AssertAddressed(orders, [TestConstants.ApiResource], [Scopes.OpenId, TestConstants.ApiScope]);
        AssertAddressed(payments, [TestConstants.OtherApiResource], [Scopes.OpenId, TestConstants.OtherApiScope]);
    }

    private static Task<JsonObject> RedeemAsync(
        HttpClient client,
        DiscoveryDocument discovery,
        (string Code, string Verifier) grant,
        string? resource)
        => ExchangeCodeForTokensAsync(client, discovery, RedeemForm(TestConstants.ConfidentialClientId, grant, resource));

    private static Dictionary<string, string> RedeemForm(
        string clientId,
        (string Code, string Verifier) grant,
        string? resource)
    {
        var form = new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.AuthorizationCode,
            [TokenRequest.Parameters.Code] = grant.Code,
            [TokenRequest.Parameters.RedirectUri] = TestConstants.RedirectUri,
            [TokenRequest.Parameters.CodeVerifier] = grant.Verifier,
            [ClientRequest.Parameters.ClientId] = clientId,
            [ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret,
        };
        if (resource is not null)
            form[TokenRequest.Parameters.Resource] = resource;

        return form;
    }

    private static void AssertAddressed(JsonObject response, string[] resources, string[] scope)
    {
        var payload = DecodeJwtPayload(response[TokenResponse.Parameters.AccessToken]!.GetValue<string>());

        Assert.Equal(resources.Order(), ExtractAudiences(payload).Order());
        Assert.Equal(scope.Order(), payload[IanaClaimTypes.Scope]!.GetValue<string>().Split(' ').Order());
        Assert.Equal(scope.Order(), response[TokenResponse.Parameters.Scope]!.GetValue<string>().Split(' ').Order());
    }
}
