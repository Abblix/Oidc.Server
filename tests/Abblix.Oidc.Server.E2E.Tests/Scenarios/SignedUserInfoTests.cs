// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net.Http.Headers;
using System.Net.Mime;
using System.Text.Json;
using System.Text.Json.Nodes;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.Model;
using Abblix.Oidc.Server.Model;
using Microsoft.Extensions.DependencyInjection;
using RegistrationMembers = Abblix.Oidc.Server.Model.ClientRegistrationRequest.Parameters;
using Xunit;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

// OpenID Connect Core 1.0 section 5.3.2: a client registering userinfo_signed_response_alg gets a signed JWT. It is
// registered dynamically, because the metadata selecting that arm is registration metadata.
public class SignedUserInfoTests(TestFactory factory) : TestBase(factory)
{
    private static async Task<(string ClientId, string ClientSecret)> RegisterSigningClientAsync(
        HttpClient client, DiscoveryDocument discovery)
    {
        var registered = await RegisterClientAsync(client, discovery, new JsonObject
        {
            [RegistrationMembers.RedirectUris] = new JsonArray { TestConstants.RedirectUri },
            [RegistrationMembers.GrantTypes] = new JsonArray { GrantTypes.AuthorizationCode },
            [RegistrationMembers.ResponseTypes] = new JsonArray { ResponseTypes.Code },
            [RegistrationMembers.TokenEndpointAuthMethod] = ClientAuthenticationMethods.ClientSecretPost,
            [RegistrationMembers.UserInfoSignedResponseAlg] = SigningAlgorithms.RS256,
        });

        return (
            registered[ClientRegistrationResponse.Parameters.ClientId]!.GetValue<string>(),
            registered[ClientRegistrationResponse.Parameters.ClientSecret]!.GetValue<string>());
    }

    private static async Task<HttpResponseMessage> CallUserInfoAsync(
        HttpClient client, DiscoveryDocument discovery, string accessToken)
    {
        Assert.NotNull(discovery.UserInfoEndpoint);

        var request = new HttpRequestMessage(HttpMethod.Get, discovery.UserInfoEndpoint);
        request.Headers.Authorization = new AuthenticationHeaderValue(TokenTypes.Bearer, accessToken);

        return await client.SendAsync(request, TestContext.Current.CancellationToken);
    }

    // The media type is asserted on its own, since a client dispatches on it, and the signature is verified against the
    // published keys: a JWT signed with the wrong key, issuer or audience would pass a shape-only check.
    [Fact]
    public async Task A_client_registering_a_signing_algorithm_gets_a_jwt_that_verifies_against_the_published_keys()
    {
        var httpClient = CreateClient();
        var discovery = await FetchDiscoveryAsync(httpClient);

        var (clientId, clientSecret) = await RegisterSigningClientAsync(httpClient, discovery);
        var accessToken = await ObtainAccessTokenAsync(httpClient, discovery, clientId, clientSecret);

        var response = await CallUserInfoAsync(httpClient, discovery, accessToken);
        var body = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);

        Assert.True(response.IsSuccessStatusCode, $"/userinfo failed: {(int)response.StatusCode} {body}");
        Assert.Equal(MediaTypes.Jwt, response.Content.Headers.ContentType?.MediaType);

        var segments = body.Split('.');
        Assert.Equal(3, segments.Length);

        var header = JsonNode.Parse(Base64UrlDecodeToString(segments[0]))!.AsObject();
        Assert.Equal(SigningAlgorithms.RS256, header[JwtClaimTypes.Algorithm]!.GetValue<string>());

        var serverJwks = JsonSerializer.Deserialize<JsonWebKeySet>(
            await httpClient.GetStringAsync(discovery.JwksUri, TestContext.Current.CancellationToken));
        Assert.NotNull(serverJwks);

        var validationResult = await CreateValidator().ValidateAsync(body, new ValidationParameters
        {
            TokenTypes = TokenTypePolicy.CheckedByCaller,
            ValidateIssuer = iss => Task.FromResult(
                iss.TrimEnd('/') == discovery.Issuer.AbsoluteUri.TrimEnd('/')),
            ValidateAudience = aud => Task.FromResult(aud.Contains(clientId)),
            ResolveIssuerSigningKeys = _ => serverJwks.Keys.ToAsyncEnumerable(),
        });

        Assert.True(validationResult.TryGetSuccess(out var token),
            validationResult.TryGetFailure(out var error)
                ? $"the signed UserInfo response did not validate: {error.Error} - {error.ErrorDescription}"
                : "the signed UserInfo response did not validate");

        Assert.False(
            string.IsNullOrEmpty(token.Payload.Subject),
            "the signed response carried no subject, so the client cannot tell whose claims these are");
    }

    // The side every existing deployment is on: signing by default would break the clients that never asked for it.
    [Fact]
    public async Task A_client_without_a_signing_algorithm_still_gets_plain_json()
    {
        var httpClient = CreateClient();
        var discovery = await FetchDiscoveryAsync(httpClient);

        var tokens = await ObtainConfidentialOfflineTokensAsync(httpClient, discovery);
        var accessToken = tokens[TokenResponse.Parameters.AccessToken]!.GetValue<string>();

        var response = await CallUserInfoAsync(httpClient, discovery, accessToken);
        var body = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);

        Assert.True(response.IsSuccessStatusCode, $"/userinfo failed: {(int)response.StatusCode} {body}");
        Assert.Equal(MediaTypeNames.Application.Json, response.Content.Headers.ContentType?.MediaType);
        Assert.NotNull(JsonNode.Parse(body)?.AsObject());
    }

    private static IJsonWebTokenValidator CreateValidator()
    {
        var services = new ServiceCollection();
        services.AddSingleton(TimeProvider.System);
        services.AddLogging();
        services.AddJsonWebTokens();
        return services.BuildServiceProvider().GetRequiredService<IJsonWebTokenValidator>();
    }

    private static string Base64UrlDecodeToString(string value)
        => System.Text.Encoding.UTF8.GetString(System.Buffers.Text.Base64Url.DecodeFromChars(value));
}
