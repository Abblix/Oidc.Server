// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using System.Net.Http.Headers;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.Model;
using Xunit;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

// A 500 on unbindable input would let an unauthenticated caller fail the server on demand. A repeated parameter
// reaches a binder as one comma-joined value, so these do not drive the binders' own refusal paths.
public class MalformedParameterBindingTests(TestFactory factory) : TestBase(factory)
{
#if !MINIMAL_API_TRANSPORT
    private static async Task<HttpResponseMessage> GetAsync(HttpClient client, string url)
        => await client.GetAsync(url, TestContext.Current.CancellationToken);
#endif

    // MVC only: under Minimal API a binding throw reaches the in-memory caller instead of becoming a status.
#if !MINIMAL_API_TRANSPORT
    [Fact]
    public async Task A_parameter_repeated_in_the_query_does_not_reach_the_endpoint_as_a_server_error()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var (_, challenge) = GeneratePkcePair();

        var url =
            $"{discovery.AuthorizationEndpoint}" +
            $"?{AuthorizationRequest.Parameters.ClientId}={TestConstants.ConfidentialClientId}" +
            $"&{AuthorizationRequest.Parameters.ResponseType}={ResponseTypes.Code}" +
            $"&{AuthorizationRequest.Parameters.RedirectUri}={Uri.EscapeDataString(TestConstants.RedirectUri)}" +
            $"&{AuthorizationRequest.Parameters.Scope}={Scopes.OpenId}" +
            $"&{AuthorizationRequest.Parameters.State}={Guid.NewGuid():N}" +
            $"&{AuthorizationRequest.Parameters.CodeChallenge}={challenge}" +
            $"&{AuthorizationRequest.Parameters.CodeChallengeMethod}={CodeChallengeMethods.S256}" +
            $"&{AuthorizationRequest.Parameters.UiLocales}=en-US" +
            $"&{AuthorizationRequest.Parameters.UiLocales}=fr-FR";

        var response = await GetAsync(client, url);

        Assert.True(
            (int)response.StatusCode < 500,
            $"a repeated parameter produced {(int)response.StatusCode}, so an unauthenticated caller can make " +
            "the authorization endpoint fail: " +
            await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
    }
#endif

    // MVC only: under Minimal API a binding throw reaches the in-memory caller instead of becoming a status.
#if !MINIMAL_API_TRANSPORT
    // claims is JSON, so a deserializing binder reads it, not the one reading the locale list.
    [Fact]
    public async Task A_json_valued_parameter_repeated_in_the_query_does_not_reach_the_endpoint_as_a_server_error()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var (_, challenge) = GeneratePkcePair();

        var claims = Uri.EscapeDataString("""{"id_token":{"email":null}}""");
        var url =
            $"{discovery.AuthorizationEndpoint}" +
            $"?{AuthorizationRequest.Parameters.ClientId}={TestConstants.ConfidentialClientId}" +
            $"&{AuthorizationRequest.Parameters.ResponseType}={ResponseTypes.Code}" +
            $"&{AuthorizationRequest.Parameters.RedirectUri}={Uri.EscapeDataString(TestConstants.RedirectUri)}" +
            $"&{AuthorizationRequest.Parameters.Scope}={Scopes.OpenId}" +
            $"&{AuthorizationRequest.Parameters.State}={Guid.NewGuid():N}" +
            $"&{AuthorizationRequest.Parameters.CodeChallenge}={challenge}" +
            $"&{AuthorizationRequest.Parameters.CodeChallengeMethod}={CodeChallengeMethods.S256}" +
            $"&{AuthorizationRequest.Parameters.Claims}={claims}" +
            $"&{AuthorizationRequest.Parameters.Claims}={claims}";

        var response = await GetAsync(client, url);

        Assert.True(
            (int)response.StatusCode < 500,
            $"a repeated JSON parameter produced {(int)response.StatusCode}: " +
            await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
    }
#endif

    // The header grammar accepts this value (scheme "this", a parameter), so the endpoint refuses, not a binder.
    [Fact]
    public async Task An_authorization_header_naming_an_unknown_scheme_is_refused_with_a_challenge()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        Assert.NotNull(discovery.UserInfoEndpoint);

        var request = new HttpRequestMessage(HttpMethod.Get, discovery.UserInfoEndpoint);
        request.Headers.TryAddWithoutValidation("Authorization", "this is not a header value");

        var response = await client.SendAsync(request, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.NotEmpty(response.Headers.WwwAuthenticate);
    }

    [Fact]
    public async Task A_bearer_token_that_is_not_ours_is_refused_with_a_challenge()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        Assert.NotNull(discovery.UserInfoEndpoint);

        var request = new HttpRequestMessage(HttpMethod.Get, discovery.UserInfoEndpoint);
        request.Headers.Authorization = new AuthenticationHeaderValue(TokenTypes.Bearer, "not-a-token-we-issued");

        var response = await client.SendAsync(request, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.NotEmpty(response.Headers.WwwAuthenticate);
    }
}
