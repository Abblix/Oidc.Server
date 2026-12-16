// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json.Nodes;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.Tests.Model;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.MinimalApi.UnitTests;
using Abblix.Oidc.Server.Model;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Xunit;
using HttpRequestHeaders = Abblix.Oidc.Server.Common.Constants.HttpRequestHeaders;
using RequestMembers = Abblix.Oidc.Server.Model.ClientRegistrationRequest.Parameters;
using ResponseMembers = Abblix.Oidc.Server.Model.ClientRegistrationResponse.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

// Authorization is not a list (RFC 9110 sections 11.6.2 and 5.3): sent twice it is invalid_request (RFC 6750
// section 3.1, RFC 6749 section 5.2). Each request here sends separate lines, never one joined value.
public class MoreThanOneAuthorizationHeaderTests(TestFactory factory) : TestBase(factory)
{
    private static readonly string BasicCredentials = Convert.ToBase64String(
        System.Text.Encoding.ASCII.GetBytes(
            $"{TestConstants.ClientSecretBasicClientId}:{TestConstants.ConfidentialClientSecret}"));

    private static void AddAuthorizationLines(HttpRequestMessage request, params string[] lines)
    {
        Assert.True(request.Headers.TryAddWithoutValidation(HttpRequestHeaders.Authorization, lines));
        Assert.Equal(lines, request.Headers.NonValidated[HttpRequestHeaders.Authorization]);
    }

    private static async Task AssertInvalidRequestAsync(HttpResponseMessage response)
    {
        var raw = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.True(response.StatusCode == HttpStatusCode.BadRequest, $"{(int)response.StatusCode}: {raw}");
        Assert.Equal(ErrorCodes.InvalidRequest, JsonNode.Parse(raw)![ErrorResponse.Parameters.Error]!.GetValue<string>());
    }

    // RFC 6750 section 3 requires WWW-Authenticate on the refusal, carrying the section 3.1 error code.
    private static void AssertBearerChallengeCarriesInvalidRequest(HttpResponseMessage response)
    {
        ChallengeAssert.Carries(
            ChallengeReader.Parse(Assert.Single(response.Headers.WwwAuthenticate).ToString()),
            TokenTypes.Bearer,
            (ErrorResponse.Parameters.Error, ErrorCodes.InvalidRequest),
            (ErrorResponse.Parameters.ErrorDescription, null));
    }

    private async Task<(HttpClient Client, Uri Endpoint, string AccessToken)> ObtainAccessTokenAsync()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var tokens = await ObtainConfidentialOfflineTokensAsync(client, discovery);
        return (client, discovery.UserInfoEndpoint!, tokens[TokenResponse.Parameters.AccessToken]!.GetValue<string>());
    }

    // RFC 9449 Figure 19 shows the Bearer and DPoP pair.
    [Theory]
    [InlineData(TokenTypes.Bearer, TokenTypes.DPoP)]
    [InlineData(TokenTypes.Bearer, TokenTypes.Bearer)]
    public async Task UserInfo_with_two_authorization_lines_is_an_invalid_request(string first, string second)
    {
        var (client, endpoint, accessToken) = await ObtainAccessTokenAsync();

        using var request = new HttpRequestMessage(HttpMethod.Get, endpoint);
        AddAuthorizationLines(request, $"{first} {accessToken}", $"{second} {accessToken}");

        var response = await client.SendAsync(request, TestContext.Current.CancellationToken);

        await AssertInvalidRequestAsync(response);
    }

    [Fact]
    public async Task UserInfo_with_two_authorization_lines_and_a_body_token_is_an_invalid_request()
    {
        var (client, endpoint, accessToken) = await ObtainAccessTokenAsync();

        using var request = new HttpRequestMessage(HttpMethod.Post, endpoint)
        {
            Content = new FormUrlEncodedContent(
                new Dictionary<string, string> { [UserInfoRequest.Parameters.AccessToken] = accessToken }),
        };
        AddAuthorizationLines(request, $"{TokenTypes.Bearer} {accessToken}", $"{TokenTypes.Bearer} {accessToken}");

        var response = await client.SendAsync(request, TestContext.Current.CancellationToken);

        await AssertInvalidRequestAsync(response);
    }

    // An empty line is a line too, so a credential behind it is not read as the only one.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task UserInfo_with_an_empty_line_before_the_credentials_is_an_invalid_request(bool tokenInBody)
    {
        var (client, endpoint, accessToken) = await ObtainAccessTokenAsync();

        using var request = new HttpRequestMessage(tokenInBody ? HttpMethod.Post : HttpMethod.Get, endpoint);
        if (tokenInBody)
        {
            request.Content = new FormUrlEncodedContent(
                new Dictionary<string, string> { [UserInfoRequest.Parameters.AccessToken] = accessToken });
        }

        AddAuthorizationLines(request, string.Empty, $"{TokenTypes.Bearer} {accessToken}");

        var response = await client.SendAsync(request, TestContext.Current.CancellationToken);

        await AssertInvalidRequestAsync(response);
    }

    [Fact]
    public async Task UserInfo_with_one_authorization_line_is_answered()
    {
        var (client, endpoint, accessToken) = await ObtainAccessTokenAsync();

        using var request = new HttpRequestMessage(HttpMethod.Get, endpoint);
        AddAuthorizationLines(request, $"{TokenTypes.Bearer} {accessToken}");

        var response = await client.SendAsync(request, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    // Control for the two-line rows: joined into one line (RFC 9110 section 5.3) the pair is no credentials, so 401,
    // which tells them apart from a host that joined the lines before the library saw them.
    [Fact]
    public async Task UserInfo_with_two_credentials_joined_into_one_line_is_read_as_no_credentials()
    {
        var (client, endpoint, accessToken) = await ObtainAccessTokenAsync();

        using var request = new HttpRequestMessage(HttpMethod.Get, endpoint);
        AddAuthorizationLines(request, $"{TokenTypes.Bearer} {accessToken}, {TokenTypes.DPoP} {accessToken}");

        var response = await client.SendAsync(request, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    private static FormUrlEncodedContent ClientCredentialsGrant(bool withSecretInBody = false)
    {
        var form = new Dictionary<string, string> { [TokenRequest.Parameters.GrantType] = GrantTypes.ClientCredentials };
        if (withSecretInBody)
        {
            form[ClientRequest.Parameters.ClientId] = TestConstants.ClientSecretBasicClientId;
            form[ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret;
        }

        return new FormUrlEncodedContent(form);
    }

    [Fact]
    public async Task Token_endpoint_with_two_basic_lines_is_an_invalid_request()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        using var request = new HttpRequestMessage(HttpMethod.Post, discovery.TokenEndpoint) { Content = ClientCredentialsGrant() };
        AddAuthorizationLines(request, $"{TokenTypes.Basic} {BasicCredentials}", $"{TokenTypes.Basic} {BasicCredentials}");

        var response = await client.SendAsync(request, TestContext.Current.CancellationToken);

        await AssertInvalidRequestAsync(response);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Token_endpoint_with_an_empty_line_before_the_credentials_is_an_invalid_request(bool withSecretInBody)
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        using var request = new HttpRequestMessage(HttpMethod.Post, discovery.TokenEndpoint)
        {
            Content = ClientCredentialsGrant(withSecretInBody),
        };
        AddAuthorizationLines(request, string.Empty, $"{TokenTypes.Basic} {BasicCredentials}");

        var response = await client.SendAsync(request, TestContext.Current.CancellationToken);

        await AssertInvalidRequestAsync(response);
    }

    [Fact]
    public async Task Token_endpoint_with_one_basic_line_is_answered()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        using var request = new HttpRequestMessage(HttpMethod.Post, discovery.TokenEndpoint) { Content = ClientCredentialsGrant() };
        AddAuthorizationLines(request, $"{TokenTypes.Basic} {BasicCredentials}");

        var response = await client.SendAsync(request, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    // RFC 6749 section 3.1: an unrecognized parameter "MUST be ignored", even one sharing a name with the host's model.
    [Fact]
    public async Task Token_endpoint_with_one_basic_line_and_an_unrecognized_field_is_answered()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        using var request = new HttpRequestMessage(HttpMethod.Post, discovery.TokenEndpoint)
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                [TokenRequest.Parameters.GrantType] = GrantTypes.ClientCredentials,
                ["clientRequest"] = "1",
            }),
        };
        AddAuthorizationLines(request, $"{TokenTypes.Basic} {BasicCredentials}");

        var response = await client.SendAsync(request, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    // One line beside the same credentials in the body is still two methods (RFC 6749 section 2.3).
    [Fact]
    public async Task Token_endpoint_with_one_basic_line_and_a_body_secret_is_an_invalid_request()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        using var request = new HttpRequestMessage(HttpMethod.Post, discovery.TokenEndpoint)
        {
            Content = ClientCredentialsGrant(withSecretInBody: true),
        };
        AddAuthorizationLines(request, $"{TokenTypes.Basic} {BasicCredentials}");

        var response = await client.SendAsync(request, TestContext.Current.CancellationToken);

        await AssertInvalidRequestAsync(response);
    }

    // These authenticate the client as the token endpoint does (RFC 7662, 7009, 9126 and 8628, OpenID CIBA Core).
    [Theory]
    [InlineData(nameof(DiscoveryDocument.IntrospectionEndpoint))]
    [InlineData(nameof(DiscoveryDocument.RevocationEndpoint))]
    [InlineData(nameof(DiscoveryDocument.PushedAuthorizationRequestEndpoint))]
    [InlineData(nameof(DiscoveryDocument.DeviceAuthorizationEndpoint))]
    [InlineData(nameof(DiscoveryDocument.BackChannelAuthenticationEndpoint))]
    public async Task Client_authenticating_endpoint_with_two_basic_lines_is_an_invalid_request(string endpointName)
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var endpoint = (Uri?)typeof(DiscoveryDocument).GetProperty(endpointName)!.GetValue(discovery);
        Assert.NotNull(endpoint);

        using var request = new HttpRequestMessage(HttpMethod.Post, endpoint)
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                [IntrospectionRequest.Parameters.Token] = "any",
                [AuthorizationRequest.Parameters.Scope] = Scopes.OpenId,
                [AuthorizationRequest.Parameters.ResponseType] = ResponseTypes.Code,
                [AuthorizationRequest.Parameters.RedirectUri] = TestConstants.RedirectUri,
            }),
        };
        AddAuthorizationLines(request, $"{TokenTypes.Basic} {BasicCredentials}", $"{TokenTypes.Basic} {BasicCredentials}");

        var response = await client.SendAsync(request, TestContext.Current.CancellationToken);

        await AssertInvalidRequestAsync(response);
    }

    private async Task<(HttpClient Client, Uri ConfigurationUri, string RegistrationAccessToken, string ClientId)>
        RegisterAsync()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var registered = await RegisterClientAsync(client, discovery, new JsonObject
        {
            [RequestMembers.RedirectUris] = new JsonArray(TestConstants.RedirectUri),
        });

        return (
            client,
            new Uri(registered[ResponseMembers.RegistrationClientUri]!.GetValue<string>(), UriKind.RelativeOrAbsolute),
            registered[ResponseMembers.RegistrationAccessToken]!.GetValue<string>(),
            registered[ResponseMembers.ClientId]!.GetValue<string>());
    }

    // RFC 7592 section 2.1 answers an invalid registration access token as RFC 6750 does, where section 3.1
    // makes more than one method an invalid_request on the Bearer challenge.
    [Theory]
    [InlineData("GET")]
    [InlineData("PUT")]
    [InlineData("DELETE")]
    public async Task Client_configuration_endpoint_with_two_bearer_lines_is_an_invalid_request(string method)
    {
        var (client, configurationUri, token, clientId) = await RegisterAsync();

        using var request = new HttpRequestMessage(new HttpMethod(method), configurationUri);
        if (method == HttpMethod.Put.Method)
        {
            request.Content = JsonContent.Create(new JsonObject
            {
                [RequestMembers.ClientId] = clientId,
                [RequestMembers.RedirectUris] = new JsonArray(TestConstants.RedirectUri),
            });
        }

        AddAuthorizationLines(request, $"{TokenTypes.Bearer} {token}", $"{TokenTypes.Bearer} {token}");

        var response = await client.SendAsync(request, TestContext.Current.CancellationToken);

        await AssertInvalidRequestAsync(response);
        AssertBearerChallengeCarriesInvalidRequest(response);
    }

    [Fact]
    public async Task Client_configuration_endpoint_with_one_bearer_line_is_answered()
    {
        var (client, configurationUri, token, _) = await RegisterAsync();

        using var request = new HttpRequestMessage(HttpMethod.Get, configurationUri);
        AddAuthorizationLines(request, $"{TokenTypes.Bearer} {token}");

        var response = await client.SendAsync(request, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    private async Task<HttpResponseMessage> RegisterWithInitialAccessTokenRequiredAsync(params string[] lines)
    {
        await using var host = Factory.WithWebHostBuilder(builder =>
            builder.ConfigureTestServices(services =>
                services.AddSingleton<IPostConfigureOptions<OidcOptions>>(_ =>
                    new PostConfigureOptions<OidcOptions>(
                        Options.DefaultName,
                        options => options.RequireInitialAccessToken = true))));

        var client = host.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = TestServerAddress.BaseAddress,
        });
        var discovery = await FetchDiscoveryAsync(client);

        using var request = new HttpRequestMessage(HttpMethod.Post, discovery.RegistrationEndpoint)
        {
            Content = JsonContent.Create(new JsonObject
            {
                [RequestMembers.RedirectUris] = new JsonArray(TestConstants.RedirectUri),
            }),
        };
        AddAuthorizationLines(request, lines);

        var response = await client.SendAsync(request, TestContext.Current.CancellationToken);
        await response.Content.LoadIntoBufferAsync(TestContext.Current.CancellationToken);
        return response;
    }

    // The lines are refused before either token is read, so neither has to be valid (RFC 6750 section 3.1).
    [Fact]
    public async Task Registration_with_two_bearer_lines_is_an_invalid_request()
    {
        var response = await RegisterWithInitialAccessTokenRequiredAsync(
            $"{TokenTypes.Bearer} first", $"{TokenTypes.Bearer} second");

        await AssertInvalidRequestAsync(response);
        AssertBearerChallengeCarriesInvalidRequest(response);
    }

    [Fact]
    public async Task Registration_with_one_bearer_line_is_judged_by_its_token()
    {
        var response = await RegisterWithInitialAccessTokenRequiredAsync($"{TokenTypes.Bearer} first");

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }
}
