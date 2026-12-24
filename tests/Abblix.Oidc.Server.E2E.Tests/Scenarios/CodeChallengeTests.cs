// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using System.Net.Http.Json;
using System.Text.Json.Nodes;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.Model;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Model;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Xunit;
using RegistrationMembers = Abblix.Oidc.Server.Model.ClientRegistrationRequest.Parameters;
using ResponseParameters = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

/// <summary>
/// The code_challenge of an authorization request (RFC 7636) from the authorization endpoint to the token endpoint.
/// </summary>
public class CodeChallengeTests(TestFactory factory) : RequestObjectTestBase(factory)
{
    private const string PlainClientId = "plain-pkce-client";

    /// <summary>
    /// RFC 7636 section 4.3: the method "defaults to "plain" if not present in the request", so the verifier itself
    /// redeems the code.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_challenge_without_a_method_is_a_plain_one(bool pushed)
    {
        await using var host = CreateHost();
        var client = CreateClientOf(host);
        var discovery = await FetchDiscoveryAsync(client);
        var (verifier, _) = GeneratePkcePair();
        var parameters = CodeFlowParameters(PlainClientId, verifier);
        parameters.Remove(AuthorizationRequest.Parameters.CodeChallengeMethod);
        if (pushed)
        {
            parameters[ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret;
            var stored = await PushAuthorizationRequestAsync(client, discovery, parameters);
            parameters = new()
            {
                [AuthorizationRequest.Parameters.ClientId] = PlainClientId,
                [AuthorizationRequest.Parameters.RequestUri] =
                    stored[AuthorizationRequest.Parameters.RequestUri]!.GetValue<string>(),
            };
        }

        var code = await AuthorizeAndExtractCodeAsync(client, discovery, parameters);

        var tokens = await ExchangeAsync(
            client, discovery, code, PlainClientId, TestConstants.ConfidentialClientSecret, verifier);
        Assert.NotNull(tokens["access_token"]);
    }

    [Fact]
    public async Task A_challenge_without_a_method_is_refused_for_a_client_not_allowed_plain()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var (verifier, _) = GeneratePkcePair();
        var parameters = CodeFlowParameters(TestConstants.ConfidentialClientId, verifier);
        parameters.Remove(AuthorizationRequest.Parameters.CodeChallengeMethod);

        Assert.Equal(ErrorCodes.InvalidRequest, await AuthorizeAndExtractErrorAsync(client, discovery, parameters));
    }

    /// <summary>
    /// RFC 7636 section 4.2: "code-challenge = 43*128unreserved".
    /// </summary>
    [Fact]
    public async Task A_malformed_challenge_is_refused_at_the_redirect_uri()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var (_, challenge) = GeneratePkcePair();

        Assert.Equal(ErrorCodes.InvalidRequest, await AuthorizeAndExtractErrorAsync(
            client, discovery, CodeFlowParameters(TestConstants.ConfidentialClientId, challenge + "=")));
    }

    /// <summary>
    /// An empty code_challenge, which a request object carries as written, is none, so a client that may leave PKCE
    /// out redeems its code without a verifier.
    /// </summary>
    [Fact]
    public async Task An_empty_challenge_inside_a_request_object_is_none()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var parameters = CodeRequestParameters();
        parameters[AuthorizationRequest.Parameters.CodeChallenge] = string.Empty;
        var signed = await SignRequestAsync(client, discovery, parameters, registeredWith: new JsonObject
        {
            [RegistrationMembers.PkceRequired] = false,
        });

        var code = await AuthorizeAndExtractCodeAsync(client, discovery, new()
        {
            [AuthorizationRequest.Parameters.ClientId] = signed.ClientId,
            [AuthorizationRequest.Parameters.Request] = signed.RequestObject,
        });

        var tokens = await ExchangeAsync(client, discovery, code, signed.ClientId, signed.ClientSecret);
        Assert.NotNull(tokens["access_token"]);
    }

    // OAuth 2.1 (draft-ietf-oauth-v2-1-17) section 4.1.1: "code-verifier = 43*128unreserved". RFC 7636 section 4.6
    // keeps invalid_grant for a well-formed verifier that does not match.
    [Theory]
    [InlineData("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjX", ErrorCodes.InvalidRequest)]
    [InlineData("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk=", ErrorCodes.InvalidRequest)]
    [InlineData("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk", ErrorCodes.InvalidGrant)]
    public async Task A_verifier_is_held_to_its_syntax_before_it_is_compared(string verifier, string expectedError)
    {
        await using var host = CreateHost();
        var client = CreateClientOf(host);
        var discovery = await FetchDiscoveryAsync(client);
        var (_, challenge) = GeneratePkcePair();
        var code = await AuthorizeAndExtractCodeAsync(client, discovery, CodeFlowParameters(PlainClientId, challenge));

        Assert.Equal(expectedError, await RefusedExchangeAsync(client, discovery, code, verifier));
    }

    // OAuth 2.1 section 4.1.3: the code_verifier is for a request that sent a code_challenge.
    [Fact]
    public async Task A_verifier_for_a_code_issued_without_a_challenge_is_an_invalid_request()
    {
        await using var host = CreateHost();
        var client = CreateClientOf(host);
        var discovery = await FetchDiscoveryAsync(client);
        var (verifier, challenge) = GeneratePkcePair();
        var parameters = CodeFlowParameters(PlainClientId, challenge);
        parameters.Remove(AuthorizationRequest.Parameters.CodeChallenge);
        parameters.Remove(AuthorizationRequest.Parameters.CodeChallengeMethod);
        var code = await AuthorizeAndExtractCodeAsync(client, discovery, parameters);

        Assert.Equal(ErrorCodes.InvalidRequest, await RefusedExchangeAsync(client, discovery, code, verifier));
    }

    private static async Task<string?> RefusedExchangeAsync(
        HttpClient client, DiscoveryDocument discovery, string code, string verifier)
    {
        using var response = await FormPostHelpers.PostFormAsync(client, discovery.TokenEndpoint,
        [
            new(TokenRequest.Parameters.GrantType, GrantTypes.AuthorizationCode),
            new(TokenRequest.Parameters.Code, code),
            new(TokenRequest.Parameters.RedirectUri, TestConstants.RedirectUri),
            new(TokenRequest.Parameters.CodeVerifier, verifier),
            new(ClientRequest.Parameters.ClientId, PlainClientId),
            new(ClientRequest.Parameters.ClientSecret, TestConstants.ConfidentialClientSecret),
        ]);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        var body = await response.Content.ReadFromJsonAsync<JsonObject>(TestContext.Current.CancellationToken);
        return body?[ResponseParameters.Error]?.GetValue<string>();
    }

    private static Task<JsonObject> ExchangeAsync(
        HttpClient client,
        DiscoveryDocument discovery,
        string code,
        string clientId,
        string clientSecret,
        string? verifier = null)
    {
        var form = new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.AuthorizationCode,
            [TokenRequest.Parameters.Code] = code,
            [TokenRequest.Parameters.RedirectUri] = TestConstants.RedirectUri,
            [ClientRequest.Parameters.ClientId] = clientId,
            [ClientRequest.Parameters.ClientSecret] = clientSecret,
        };
        if (verifier is not null)
            form[TokenRequest.Parameters.CodeVerifier] = verifier;

        return ExchangeCodeForTokensAsync(client, discovery, form);
    }

    private WebApplicationFactory<Program> CreateHost()
        => Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
            services.PostConfigure<OidcOptions>(options =>
            {
                var template = options.Clients.Single(client => client.ClientId == TestConstants.ConfidentialClientId);
                options.Clients =
                [
                    .. options.Clients,
                    new ClientInfo(PlainClientId)
                    {
                        ClientSecrets = template.ClientSecrets,
                        TokenEndpointAuthMethod = template.TokenEndpointAuthMethod,
                        RedirectUris = template.RedirectUris,
                        AllowedGrantTypes = [GrantTypes.AuthorizationCode],
                        PlainPkceAllowed = true,
                        PkceRequired = false,
                    },
                ];
            })));

    private static HttpClient CreateClientOf(WebApplicationFactory<Program> host)
        => host.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = TestServerAddress.BaseAddress,
        });
}
