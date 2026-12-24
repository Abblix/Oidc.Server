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
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Model;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Xunit;
using ResponseParameters = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

// RFC 6749 section 1.9: "Unless otherwise noted, all the protocol parameter names and values are case sensitive."
public class UnsupportedGrantTypeTests(TestFactory factory) : TestBase(factory)
{
    private const string CodeRespelled = "Authorization_Code";
    private const string ClientCredentialsRespelled = "Client_Credentials";
    private const string PublicClientId = "public-service";

    [Fact]
    public async Task A_code_is_redeemed_only_under_the_exact_grant_type()
    {
        await using var host = HostWith(options => ConfidentialClientOf(options).AllowedGrantTypes =
            [GrantTypes.AuthorizationCode, CodeRespelled]);
        var client = ClientOf(host);
        var discovery = await FetchDiscoveryAsync(client);
        var (verifier, challenge) = GeneratePkcePair();
        var redemption = new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = CodeRespelled,
            [TokenRequest.Parameters.Code] = await AuthorizeAndExtractCodeAsync(client, discovery, new()
            {
                [AuthorizationRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
                [AuthorizationRequest.Parameters.ResponseType] = ResponseTypes.Code,
                [AuthorizationRequest.Parameters.RedirectUri] = TestConstants.RedirectUri,
                [AuthorizationRequest.Parameters.Scope] = Scopes.OpenId,
                [AuthorizationRequest.Parameters.CodeChallenge] = challenge,
                [AuthorizationRequest.Parameters.CodeChallengeMethod] = CodeChallengeMethods.S256,
            }),
            [TokenRequest.Parameters.RedirectUri] = TestConstants.RedirectUri,
            [TokenRequest.Parameters.CodeVerifier] = verifier,
            [ClientRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
            [ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret,
        };

        string?[] answers =
        [
            await ErrorAsync(client, discovery.TokenEndpoint, redemption),
            await ErrorAsync(client, discovery.TokenEndpoint, redemption),
        ];
        Assert.All(answers, answer => Assert.Equal(ErrorCodes.UnsupportedGrantType, answer));

        redemption[TokenRequest.Parameters.GrantType] = GrantTypes.AuthorizationCode;
        Assert.Null(await ErrorAsync(client, discovery.TokenEndpoint, redemption));
        Assert.Equal(ErrorCodes.InvalidGrant, await ErrorAsync(client, discovery.TokenEndpoint, redemption));
    }

    [Fact]
    public async Task A_client_authenticating_with_none_is_not_served_a_respelled_client_credentials_grant()
    {
        await using var host = HostWith(options => options.Clients =
        [
            .. options.Clients,
            new ClientInfo(PublicClientId)
            {
                TokenEndpointAuthMethod = ClientAuthenticationMethods.None,
                AllowedGrantTypes = [ClientCredentialsRespelled],
            },
        ]);
        var client = ClientOf(host);
        var discovery = await FetchDiscoveryAsync(client);

        Assert.Equal(ErrorCodes.UnsupportedGrantType, await ErrorAsync(client, discovery.TokenEndpoint, new()
        {
            [TokenRequest.Parameters.GrantType] = ClientCredentialsRespelled,
            [ClientRequest.Parameters.ClientId] = PublicClientId,
        }));
    }

    private WebApplicationFactory<Program> HostWith(Action<OidcOptions> configure)
        => Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(
            services => services.PostConfigure(configure)));

    private static ClientInfo ConfidentialClientOf(OidcOptions options)
        => options.Clients.Single(client => client.ClientId == TestConstants.ConfidentialClientId);

    private static HttpClient ClientOf(WebApplicationFactory<Program> host)
        => host.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = TestServerAddress.BaseAddress,
        });

    /// <summary>
    /// The error a token request is answered with, or null when tokens are issued.
    /// </summary>
    private static async Task<string?> ErrorAsync(
        HttpClient client, Uri tokenEndpoint, Dictionary<string, string> request)
    {
        using var response = await FormPostHelpers.PostFormAsync(client, tokenEndpoint, request);
        var body = JsonNode.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))!;
        var error = body[ResponseParameters.Error]?.GetValue<string>();
        Assert.Equal(error is null ? HttpStatusCode.OK : HttpStatusCode.BadRequest, response.StatusCode);
        return error;
    }
}
