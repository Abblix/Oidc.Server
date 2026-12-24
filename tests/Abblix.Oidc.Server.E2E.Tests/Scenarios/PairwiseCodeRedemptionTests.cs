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
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.Model;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Features;
using Abblix.Oidc.Server.Features.PairwiseIdentifiers;
using Abblix.Oidc.Server.Model;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Xunit;
using RequestMembers = Abblix.Oidc.Server.Model.ClientRegistrationRequest.Parameters;
using ResponseMembers = Abblix.Oidc.Server.Model.ClientRegistrationResponse.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

// A code is redeemed for the identifier of the sector the client holds at redemption, so it is redeemed only when it was
// delivered to a redirect URI the client still holds
public class PairwiseCodeRedemptionTests(TestFactory factory) : TestBase(factory)
{
    private const string ClientId = "pairwise-code-client";
    private const string DeliveredTo = "https://own.example.org/cb";

    [Theory]
    [InlineData(DeliveredTo, true)]
    [InlineData(TestConstants.RedirectUri, false)]
    public async Task ACodeDeliveredToAURIOfTheClientRegisteredAgain_IsRedeemedOnlyWhereTheClientStillHoldsIt(
        string registeredAgainWith, bool redeemed)
    {
        using var host = Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
        {
            services.PostConfigure<OidcOptions>(options =>
                options.NewClientOptions = options.NewClientOptions with { AcceptProposedClientId = true });
            services.AddPairwiseSubjectIdentifiers(
                new PairwiseSubjectSettings { Salt = Convert.ToBase64String(new byte[32]) });
        }));
        var client = host.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = TestServerAddress.BaseAddress,
        });
        var discovery = await FetchDiscoveryAsync(client);
        var first = await RegisterClientAsync(client, discovery, PairwiseClient(DeliveredTo));
        var (verifier, challenge) = GeneratePkcePair();
        var parameters = CodeFlowParameters(ClientId, challenge);
        parameters[AuthorizationRequest.Parameters.RedirectUri] = DeliveredTo;
        var code = await AuthorizeAndExtractCodeAsync(client, discovery, parameters);

        using var removal = new HttpRequestMessage(
            HttpMethod.Delete, first[ResponseMembers.RegistrationClientUri]!.GetValue<string>());
        removal.Headers.Authorization = new AuthenticationHeaderValue(
            TokenTypes.Bearer, first[ResponseMembers.RegistrationAccessToken]!.GetValue<string>());
        using var removed = await client.SendAsync(removal, TestContext.Current.CancellationToken);
        Assert.True(removed.IsSuccessStatusCode, $"{(int)removed.StatusCode}");
        await RegisterClientAsync(client, discovery, PairwiseClient(registeredAgainWith));

        using var response = await FormPostHelpers.PostFormAsync(
            client,
            discovery.TokenEndpoint,
            new Dictionary<string, string>
            {
                [TokenRequest.Parameters.GrantType] = GrantTypes.AuthorizationCode,
                [TokenRequest.Parameters.Code] = code,
                [TokenRequest.Parameters.RedirectUri] = DeliveredTo,
                [ClientRequest.Parameters.ClientId] = ClientId,
                [TokenRequest.Parameters.CodeVerifier] = verifier,
            });

        Assert.Equal(redeemed, response.IsSuccessStatusCode);
        if (!redeemed)
        {
            var body = JsonNode.Parse(
                await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))!;
            Assert.Equal(ErrorCodes.InvalidGrant, body["error"]!.GetValue<string>());
        }
    }

    private static JsonObject PairwiseClient(string redirectUri) => new()
    {
        [RequestMembers.ClientId] = ClientId,
        [RequestMembers.RedirectUris] = new JsonArray(redirectUri),
        [RequestMembers.SubjectType] = SubjectTypes.Pairwise,
        [RequestMembers.GrantTypes] = new JsonArray(GrantTypes.AuthorizationCode),
        [RequestMembers.ResponseTypes] = new JsonArray(ResponseTypes.Code),
        [RequestMembers.TokenEndpointAuthMethod] = ClientAuthenticationMethods.None,
    };
}
