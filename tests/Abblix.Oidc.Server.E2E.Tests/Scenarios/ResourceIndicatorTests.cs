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
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.Model;
using Abblix.Oidc.Server.Endpoints.Introspection.Interfaces;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.Common.Constants;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Xunit;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

// RFC 8707: client_credentials has no authorization step, so the requested resource is itself the authorized audience.
public class ResourceIndicatorTests(TestFactory factory) : TestBase(factory)
{
    [Fact]
    public async Task ClientCredentials_with_registered_resource_sets_token_audience()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        var tokens = await ExchangeCodeForTokensAsync(client, discovery, new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.ClientCredentials,
            [ClientRequest.Parameters.ClientId] = TestConstants.ClientCredentialsClientId,
            [ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret,
            [TokenRequest.Parameters.Resource] = TestConstants.ApiResource,
        });

        var payload = DecodeJwtPayload(tokens[TokenResponse.Parameters.AccessToken]!.GetValue<string>());
        var audiences = ExtractAudiences(payload);

        Assert.Contains(TestConstants.ApiResource, audiences);
        Assert.DoesNotContain(TestConstants.ClientCredentialsClientId, audiences);
    }

    // RFC 8707 section 2 names a resource by its URI, and the audience of the token repeats that URI, user info included.
    [Theory]
    [InlineData("https://someone@api.example.com/orders")]
    [InlineData("https://@api.example.com/orders")]
    public async Task ClientCredentials_with_a_resource_written_with_user_info_is_refused(string resource)
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        using var response = await FormPostHelpers.PostFormAsync(
            client, discovery.TokenEndpoint, new Dictionary<string, string>
            {
                [TokenRequest.Parameters.GrantType] = GrantTypes.ClientCredentials,
                [ClientRequest.Parameters.ClientId] = TestConstants.ClientCredentialsClientId,
                [ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret,
                [TokenRequest.Parameters.Resource] = resource,
            });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(ErrorCodes.InvalidTarget, await ErrorResponseReader.ErrorCodeOf(response));
    }

    [Fact]
    public async Task ClientCredentials_without_resource_falls_back_to_issuer_audience()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        var tokens = await ExchangeCodeForTokensAsync(client, discovery, new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.ClientCredentials,
            [ClientRequest.Parameters.ClientId] = TestConstants.ClientCredentialsClientId,
            [ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret,
        });

        var payload = DecodeJwtPayload(tokens[TokenResponse.Parameters.AccessToken]!.GetValue<string>());
        var audiences = ExtractAudiences(payload);

        // Without a resource the audience names this server: RFC 9068 Section 4 has a resource server reject a token
        // not naming it, so the client id, the party asking, is refused by every conforming one.
        Assert.Contains(discovery.Issuer.OriginalString, audiences);
        Assert.DoesNotContain(TestConstants.ClientCredentialsClientId, audiences);
    }

    // Introspection validates the audience, and calling a resource's own token inactive would deny it was ever issued.
    [Fact]
    public async Task Access_token_for_a_named_resource_introspects_as_active()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        var tokens = await ExchangeCodeForTokensAsync(client, discovery, new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.ClientCredentials,
            [ClientRequest.Parameters.ClientId] = TestConstants.ClientCredentialsClientId,
            [ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret,
            [TokenRequest.Parameters.Resource] = TestConstants.ApiResource,
        });
        var accessToken = tokens[TokenResponse.Parameters.AccessToken]!.GetValue<string>();

        Assert.NotNull(discovery.IntrospectionEndpoint);
        using var introspectRequest = new HttpRequestMessage(HttpMethod.Post, discovery.IntrospectionEndpoint);
        introspectRequest.Content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            [ClientRequest.Parameters.ClientId] = TestConstants.ClientCredentialsClientId,
            [ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret,
            [IntrospectionRequest.Parameters.Token] = accessToken,
            [IntrospectionRequest.Parameters.TokenTypeHint] = UserInfoRequest.Parameters.AccessToken,
        });

        var response = await client.SendAsync(introspectRequest, TestContext.Current.CancellationToken);
        var raw = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.True(response.IsSuccessStatusCode, $"introspect failed: {(int)response.StatusCode} {raw}");

        var body = JsonNode.Parse(raw)?.AsObject();
        Assert.NotNull(body);
        Assert.True(
            body[IntrospectionSuccess.Parameters.Active]!.GetValue<bool>(),
            $"a token minted for {TestConstants.ApiResource} was reported inactive: {raw}");
    }

    // Control for UserInfo_rejects_a_token_minted_for_another_resource, against refusing everything.
    [Fact]
    public async Task UserInfo_accepts_a_token_whose_audience_is_the_issuer()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        var tokens = await ObtainConfidentialOfflineTokensAsync(client, discovery);
        var accessToken = tokens[TokenResponse.Parameters.AccessToken]!.GetValue<string>();

        var audiences = ExtractAudiences(DecodeJwtPayload(accessToken));
        Assert.Contains(discovery.Issuer.OriginalString, audiences);

        var response = await SendUserInfoAsync(client, discovery, accessToken);
        var raw = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.True(response.IsSuccessStatusCode, $"/userinfo rejected an issuer-audienced token: {raw}");
    }

    // RFC 9068 Section 4: the token "MUST be rejected if aud does not contain a resource indicator of the current
    // resource server as a valid audience", and UserInfo is a protected resource (OpenID Connect Core 1.0 Section 1.2).
    [Fact]
    public async Task UserInfo_rejects_a_token_minted_for_another_resource()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        var accessToken = await ObtainResourceScopedUserAccessTokenAsync(client, discovery);

        var audiences = ExtractAudiences(DecodeJwtPayload(accessToken));
        Assert.Equal([TestConstants.ApiResource], audiences);

        var response = await SendUserInfoAsync(client, discovery, accessToken);
        var raw = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.False(
            response.IsSuccessStatusCode,
            $"/userinfo accepted a token minted for {TestConstants.ApiResource}: {raw}");
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    // RFC 8707 section 2.2 shows a refresh token redeemed for the resource of its grant.
    [Fact]
    public async Task A_refresh_token_of_a_grant_for_a_resource_is_redeemed()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var refreshToken = (await ObtainResourceGrantTokensAsync(client, discovery))[TokenResponse.Parameters.RefreshToken]!
            .GetValue<string>();

        var refreshed = await ExchangeCodeForTokensAsync(client, discovery, new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.RefreshToken,
            [TokenRequest.Parameters.RefreshToken] = refreshToken,
            [ClientRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
            [ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret,
        });

        var payload = DecodeJwtPayload(refreshed[TokenResponse.Parameters.AccessToken]!.GetValue<string>());
        Assert.Equal([TestConstants.ApiResource], ExtractAudiences(payload));
    }

    [Fact]
    public async Task A_refresh_token_of_a_grant_for_a_resource_is_exchanged()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var refreshToken = (await ObtainResourceGrantTokensAsync(client, discovery))[TokenResponse.Parameters.RefreshToken]!
            .GetValue<string>();

        var exchanged = await ExchangeCodeForTokensAsync(client, discovery, new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.TokenExchange,
            [TokenRequest.Parameters.SubjectToken] = refreshToken,
            [TokenRequest.Parameters.SubjectTokenType] = TokenExchangeTokenTypes.RefreshToken,
            [ClientRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
            [ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret,
        });

        Assert.NotNull(exchanged[TokenResponse.Parameters.AccessToken]);
    }

    // Only the token type tells an access token of the grant from a refresh token, whatever the audience says.
    [Fact]
    public async Task An_access_token_of_a_grant_for_a_resource_is_refused_as_a_refresh_token()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var accessToken = (await ObtainResourceGrantTokensAsync(client, discovery))[TokenResponse.Parameters.AccessToken]!
            .GetValue<string>();

        var response = await FormPostHelpers.PostFormAsync(client, discovery.TokenEndpoint, new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.RefreshToken,
            [TokenRequest.Parameters.RefreshToken] = accessToken,
            [ClientRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
            [ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret,
        });
        var body = JsonNode.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(ErrorCodes.InvalidGrant, body?[ErrorResponse.Parameters.Error]?.GetValue<string>());
    }

    // RFC 8707 section 2.2: a resource outside the client's list is refused with invalid_target.
    [Theory]
    [InlineData(TestConstants.ApiResource, HttpStatusCode.OK)]
    [InlineData(TestConstants.OtherApiResource, HttpStatusCode.BadRequest)]
    public async Task A_resource_outside_the_clients_list_is_refused(string resource, HttpStatusCode expected)
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        using var response = await FormPostHelpers.PostFormAsync(client, discovery.TokenEndpoint, new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.ClientCredentials,
            [ClientRequest.Parameters.ClientId] = TestConstants.AllowedResourceClientId,
            [ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret,
            [TokenRequest.Parameters.Resource] = resource,
        });
        var body = JsonNode.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))!;

        Assert.Equal(expected, response.StatusCode);
        if (expected == HttpStatusCode.OK)
        {
            var payload = DecodeJwtPayload(body[TokenResponse.Parameters.AccessToken]!.GetValue<string>());
            Assert.Equal([resource], ExtractAudiences(payload));
        }
        else
        {
            Assert.Equal(ErrorCodes.InvalidTarget, body[ErrorResponse.Parameters.Error]?.GetValue<string>());
        }
    }

    private static async Task<HttpResponseMessage> SendUserInfoAsync(
        HttpClient client, DiscoveryDocument discovery, string accessToken)
    {
        Assert.NotNull(discovery.UserInfoEndpoint);
        using var request = new HttpRequestMessage(HttpMethod.Get, discovery.UserInfoEndpoint);
        request.Headers.Authorization = new AuthenticationHeaderValue(TokenTypes.Bearer, accessToken);
        return await client.SendAsync(request, TestContext.Current.CancellationToken);
    }

    private static async Task<string> ObtainResourceScopedUserAccessTokenAsync(
        HttpClient client, DiscoveryDocument discovery)
    {
        var (verifier, challenge) = GeneratePkcePair();

        var code = await AuthorizeAndExtractCodeAsync(client, discovery, new Dictionary<string, string>
        {
            [AuthorizationRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
            [AuthorizationRequest.Parameters.ResponseType] = ResponseTypes.Code,
            [AuthorizationRequest.Parameters.RedirectUri] = TestConstants.RedirectUri,
            [AuthorizationRequest.Parameters.Scope] = Scopes.OpenId,
            [AuthorizationRequest.Parameters.State] = Guid.NewGuid().ToString("N"),
            [AuthorizationRequest.Parameters.Nonce] = Guid.NewGuid().ToString("N"),
            [AuthorizationRequest.Parameters.CodeChallenge] = challenge,
            [AuthorizationRequest.Parameters.CodeChallengeMethod] = CodeChallengeMethods.S256,
            [AuthorizationRequest.Parameters.Resource] = TestConstants.ApiResource,
        });

        var tokens = await ExchangeCodeForTokensAsync(client, discovery, new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.AuthorizationCode,
            [TokenRequest.Parameters.Code] = code,
            [TokenRequest.Parameters.RedirectUri] = TestConstants.RedirectUri,
            [TokenRequest.Parameters.CodeVerifier] = verifier,
            [ClientRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
            [ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret,
            [TokenRequest.Parameters.Resource] = TestConstants.ApiResource,
        });

        return tokens[TokenResponse.Parameters.AccessToken]!.GetValue<string>();
    }

    [Fact]
    public async Task ClientCredentials_with_unregistered_resource_is_rejected_as_invalid_target()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        var response = await FormPostHelpers.PostFormAsync(client, discovery.TokenEndpoint, new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.ClientCredentials,
            [ClientRequest.Parameters.ClientId] = TestConstants.ClientCredentialsClientId,
            [ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret,
            [TokenRequest.Parameters.Resource] = "https://unregistered.example.com/api",
        });

        var raw = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.False(response.IsSuccessStatusCode,
            $"Expected invalid_target rejection, but got {(int)response.StatusCode}: {raw}");
        var error = JsonNode.Parse(raw)?.AsObject();
        Assert.Equal(ErrorCodes.InvalidTarget, error?[ErrorResponse.Parameters.Error]?.GetValue<string>());
    }

    // RFC 9068 section 3 requires a default audience, and section 4 has a resource server reject an aud not naming it,
    // so a client identifier there is a value no conforming resource server accepts.
    [Fact]
    public async Task ClientCredentials_without_resource_uses_the_configured_default_indicator()
    {
        await using var host = CreateHostWithDefaultResource();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        var tokens = await ExchangeCodeForTokensAsync(client, discovery, new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.ClientCredentials,
            [ClientRequest.Parameters.ClientId] = TestConstants.ClientCredentialsClientId,
            [ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret,
        });

        var payload = DecodeJwtPayload(tokens[TokenResponse.Parameters.AccessToken]!.GetValue<string>());
        var audiences = ExtractAudiences(payload);

        Assert.Contains(TestConstants.ApiResource, audiences);
        Assert.DoesNotContain(TestConstants.ClientCredentialsClientId, audiences);
    }

    [Fact]
    public async Task ClientCredentials_with_resource_keeps_it_over_the_default()
    {
        await using var host = CreateHostWithDefaultResource();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        var tokens = await ExchangeCodeForTokensAsync(client, discovery, new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.ClientCredentials,
            [ClientRequest.Parameters.ClientId] = TestConstants.ClientCredentialsClientId,
            [ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret,
            [TokenRequest.Parameters.Resource] = TestConstants.ApiResource,
        });

        var payload = DecodeJwtPayload(tokens[TokenResponse.Parameters.AccessToken]!.GetValue<string>());

        Assert.Equal([TestConstants.ApiResource], ExtractAudiences(payload));
    }

    [Fact]
    public async Task ClientCredentials_asking_for_a_resources_scope_gets_a_token_for_it_when_inferring()
    {
        await using var host = Factory.WithWebHostBuilder(builder =>
            builder.ConfigureTestServices(services =>
                services.AddSingleton<IPostConfigureOptions<TestTenantSettings>>(_ =>
                    new PostConfigureOptions<TestTenantSettings>(
                        Options.DefaultName,
                        tenant => tenant.InferResourceFromScope = true))));
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        var tokens = await ExchangeCodeForTokensAsync(client, discovery, new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.ClientCredentials,
            [ClientRequest.Parameters.ClientId] = TestConstants.ClientCredentialsClientId,
            [ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret,
            [TokenRequest.Parameters.Scope] = TestConstants.ApiScope,
        });

        var payload = DecodeJwtPayload(tokens[TokenResponse.Parameters.AccessToken]!.GetValue<string>());
        Assert.Equal([TestConstants.ApiResource], ExtractAudiences(payload));
        Assert.Contains(TestConstants.ApiScope, payload[IanaClaimTypes.Scope]!.GetValue<string>().Split(' '));
    }

    [Fact]
    public async Task ClientCredentials_asking_for_a_resources_scope_without_it_is_refused_when_not_inferring()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        var response = await FormPostHelpers.PostFormAsync(client, discovery.TokenEndpoint, new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.ClientCredentials,
            [ClientRequest.Parameters.ClientId] = TestConstants.ClientCredentialsClientId,
            [ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret,
            [TokenRequest.Parameters.Scope] = TestConstants.ApiScope,
        });

        var raw = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.Equal(ErrorCodes.InvalidScope, JsonNode.Parse(raw)?[ErrorResponse.Parameters.Error]?.GetValue<string>());
    }

    private WebApplicationFactory<Program> CreateHostWithDefaultResource()
        => Factory.WithWebHostBuilder(builder =>
            builder.ConfigureTestServices(services =>
                services.AddSingleton<IPostConfigureOptions<TestTenantSettings>>(_ =>
                    new PostConfigureOptions<TestTenantSettings>(
                        Options.DefaultName,
                        tenant => tenant.DefaultResourceIndicator = new Uri(TestConstants.ApiResource)))));

    // The JWE header must name the resource's own kid: it could not read a token encrypted to the server's key.
    [Fact]
    public async Task ClientCredentials_with_resource_publishing_a_key_encrypts_the_token_to_it()
    {
        var resourceKey = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Encryption);
        resourceKey = resourceKey with { KeyId = "orders-api-enc" };

        await using var host = CreateHostWithResourceKey(resourceKey);
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        var tokens = await ExchangeCodeForTokensAsync(client, discovery, new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.ClientCredentials,
            [ClientRequest.Parameters.ClientId] = TestConstants.ClientCredentialsClientId,
            [ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret,
            [TokenRequest.Parameters.Resource] = TestConstants.ApiResource,
        });

        var accessToken = tokens[TokenResponse.Parameters.AccessToken]!.GetValue<string>();

        var segments = accessToken.Split('.');
        Assert.True(segments.Length == 5, $"Expected a JWE (5 segments), got {segments.Length}");

        var header = JsonNode.Parse(Base64UrlDecode(segments[0]))?.AsObject();
        Assert.NotNull(header);
        Assert.Equal(resourceKey.KeyId, header[JwtClaimTypes.KeyId]?.GetValue<string>());
    }

    // The server holds an encryption key too, so the JWE header shows which of the two was chosen.
    private WebApplicationFactory<Program> CreateHostWithResourceKey(JsonWebKey resourceKey)
        => Factory.WithWebHostBuilder(builder =>
            builder.ConfigureTestServices(services =>
                services.AddSingleton<IPostConfigureOptions<TestTenantSettings>>(_ =>
                    new PostConfigureOptions<TestTenantSettings>(
                        Options.DefaultName,
                        tenant =>
                        {
                            tenant.EncryptionKeys =
                            [
                                JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Encryption) with
                                {
                                    KeyId = "server-enc",
                                },
                            ];
                            tenant.Resources =
                            [
                                new ResourceDefinition(new Uri(TestConstants.ApiResource))
                                {
                                    Jwks = new JsonWebKeySet([resourceKey]),
                                },
                            ];
                        }))));

    private static HttpClient CreateClientFor(WebApplicationFactory<Program> host)
        => host.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = TestServerAddress.BaseAddress,
        });

}
