// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.Model;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Endpoints.DynamicClientManagement.Interfaces;
using Abblix.Oidc.Server.Endpoints.Introspection.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.LogoutNotification;
using Abblix.Oidc.Server.Features.Tokens;
using Abblix.Oidc.Server.Model;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

/// <summary>
/// RFC 8725 section 3.11: every JWT this server signs is accepted only where its own kind belongs, at the introspection
/// endpoint and as either token of an exchange.
/// </summary>
public class TokenKindTests(TestFactory factory) : TestBase(factory)
{
    private const string ClientId = "e2e-token-kinds";

    public enum Kind
    {
        AccessToken,
        RefreshToken,
        IdToken,
        LogoutToken,
        RegistrationAccessToken,
        InitialAccessToken,
        UserInfoResponse,
        IntrospectionResponse,
        AuthorizationResponse,
    }

    [Theory]
    [InlineData(Kind.AccessToken, true)]
    [InlineData(Kind.RefreshToken, true)]
    [InlineData(Kind.IdToken, false)]
    [InlineData(Kind.LogoutToken, false)]
    [InlineData(Kind.UserInfoResponse, false)]
    [InlineData(Kind.IntrospectionResponse, false)]
    [InlineData(Kind.AuthorizationResponse, false)]
    public async Task Introspection_ReportsOnTheTokensOfItsProtocol(Kind kind, bool active)
    {
        await using var host = CreateHost();
        var (client, discovery) = await EndpointsAsync(host);
        var token = await ObtainAsync(host, client, discovery, kind);

        var response = await IntrospectAsync(client, discovery, token, ClientId);

        Assert.Equal(active, response[IntrospectionSuccess.Parameters.Active]!.GetValue<bool>());
    }

    [Theory]
    [InlineData(Kind.AccessToken, TokenExchangeTokenTypes.AccessToken, true)]
    [InlineData(Kind.AccessToken, TokenExchangeTokenTypes.Jwt, true)]
    [InlineData(Kind.AccessToken, TokenExchangeTokenTypes.IdToken, false)]
    [InlineData(Kind.IdToken, TokenExchangeTokenTypes.IdToken, true)]
    [InlineData(Kind.IdToken, TokenExchangeTokenTypes.Jwt, true)]
    [InlineData(Kind.IdToken, TokenExchangeTokenTypes.AccessToken, false)]
    [InlineData(Kind.RefreshToken, TokenExchangeTokenTypes.RefreshToken, true)]
    [InlineData(Kind.RefreshToken, TokenExchangeTokenTypes.IdToken, false)]
    [InlineData(Kind.RefreshToken, TokenExchangeTokenTypes.Jwt, false)]
    [InlineData(Kind.LogoutToken, TokenExchangeTokenTypes.IdToken, false)]
    [InlineData(Kind.LogoutToken, TokenExchangeTokenTypes.Jwt, false)]
    [InlineData(Kind.RegistrationAccessToken, TokenExchangeTokenTypes.IdToken, false)]
    [InlineData(Kind.RegistrationAccessToken, TokenExchangeTokenTypes.Jwt, false)]
    [InlineData(Kind.InitialAccessToken, TokenExchangeTokenTypes.IdToken, false)]
    [InlineData(Kind.InitialAccessToken, TokenExchangeTokenTypes.Jwt, false)]
    [InlineData(Kind.UserInfoResponse, TokenExchangeTokenTypes.IdToken, false)]
    [InlineData(Kind.UserInfoResponse, TokenExchangeTokenTypes.Jwt, false)]
    [InlineData(Kind.IntrospectionResponse, TokenExchangeTokenTypes.Jwt, false)]
    [InlineData(Kind.AuthorizationResponse, TokenExchangeTokenTypes.Jwt, false)]
    public async Task Exchange_TakesATokenUnderItsOwnType(Kind kind, string tokenType, bool exchanged)
    {
        await using var host = CreateHost();
        var (client, discovery) = await EndpointsAsync(host);
        var token = await ObtainAsync(host, client, discovery, kind);

        await AssertExchangeAsync(client, discovery, exchanged, new()
        {
            [TokenRequest.Parameters.SubjectToken] = token,
            [TokenRequest.Parameters.SubjectTokenType] = tokenType,
        });
        await AssertExchangeAsync(client, discovery, exchanged, new()
        {
            [TokenRequest.Parameters.SubjectToken] = await ObtainAsync(host, client, discovery, Kind.AccessToken),
            [TokenRequest.Parameters.SubjectTokenType] = TokenExchangeTokenTypes.AccessToken,
            [TokenRequest.Parameters.ActorToken] = token,
            [TokenRequest.Parameters.ActorTokenType] = tokenType,
        });
    }

    private static async Task AssertExchangeAsync(
        HttpClient client, DiscoveryDocument discovery, bool exchanged, Dictionary<string, string> form)
    {
        form[TokenRequest.Parameters.GrantType] = GrantTypes.TokenExchange;
        form[ClientRequest.Parameters.ClientId] = ClientId;
        form[ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret;

        using var response = await FormPostHelpers.PostFormAsync(client, discovery.TokenEndpoint, form);

        var body = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.True(
            response.StatusCode == (exchanged ? HttpStatusCode.OK : HttpStatusCode.BadRequest),
            $"{(int)response.StatusCode} {body}");
        if (!exchanged)
        {
            Assert.Contains(ErrorCodes.InvalidRequest, body, StringComparison.Ordinal);
        }
    }

    private static async Task<string> ObtainAsync(
        WebApplicationFactory<Program> host, HttpClient client, DiscoveryDocument discovery, Kind kind)
    {
        var now = TimeProvider.System.GetUtcNow();
        await using var scope = host.Services.CreateAsyncScope();
        var services = scope.ServiceProvider;
        switch (kind)
        {
            case Kind.AccessToken:
                return await CodeFlowTokenAsync(client, discovery, UserInfoRequest.Parameters.AccessToken);

            case Kind.RefreshToken:
                return await CodeFlowTokenAsync(client, discovery, TokenRequest.Parameters.RefreshToken);

            case Kind.IdToken:
                return await CodeFlowTokenAsync(client, discovery, "id_token");

            case Kind.LogoutToken:
                var clientInfo = await services.GetRequiredService<IClientInfoProvider>().TryFindClientAsync(ClientId);
                var logoutToken = await services.GetRequiredService<ILogoutTokenService>().CreateLogoutTokenAsync(
                    clientInfo!, new LogoutContext("e2e-session", "e2e-subject", TestConstants.Issuer));
                return logoutToken.EncodedJwt;

            case Kind.RegistrationAccessToken:
                return await services.GetRequiredService<IRegistrationAccessTokenService>()
                    .IssueTokenAsync(ClientId, now, TimeSpan.FromMinutes(5), "registration");

            case Kind.InitialAccessToken:
                return await services.GetRequiredService<IInitialAccessTokenService>()
                    .IssueTokenAsync(ClientId, now, TimeSpan.FromMinutes(5));

            case Kind.UserInfoResponse:
                using (var request = new HttpRequestMessage(HttpMethod.Get, discovery.UserInfoEndpoint))
                {
                    request.Headers.Authorization = new AuthenticationHeaderValue(
                        TokenTypes.Bearer, await ObtainAsync(host, client, discovery, Kind.AccessToken));
                    return await ReadJwtAsync(client, request);
                }

            case Kind.IntrospectionResponse:
                using (var request = new HttpRequestMessage(HttpMethod.Post, discovery.IntrospectionEndpoint))
                {
                    request.Content = new FormUrlEncodedContent(new Dictionary<string, string>
                    {
                        [IntrospectionRequest.Parameters.Token] =
                            await ObtainAsync(host, client, discovery, Kind.AccessToken),
                        [ClientRequest.Parameters.ClientId] = ClientId,
                        [ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret,
                    });
                    request.Headers.Accept.ParseAdd(MediaTypes.TokenIntrospectionJwt);
                    return await ReadJwtAsync(client, request);
                }

            case Kind.AuthorizationResponse:
                var parameters = AuthorizationParameters(GeneratePkcePair().Item2);
                parameters[AuthorizationRequest.Parameters.ResponseMode] = ResponseModes.QueryJwt;
                return await AuthorizeAndExtractResponseJwtAsync(client, discovery, parameters);

            default:
                throw new ArgumentOutOfRangeException(nameof(kind), kind, null);
        }
    }

    private static async Task<string> ReadJwtAsync(HttpClient client, HttpRequestMessage request)
    {
        using var response = await client.SendAsync(request, TestContext.Current.CancellationToken);
        var body = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.True(response.IsSuccessStatusCode, $"{(int)response.StatusCode} {body}");
        Assert.Equal(3, body.Split('.').Length);
        return body;
    }

    private static async Task<string> CodeFlowTokenAsync(HttpClient client, DiscoveryDocument discovery, string token)
    {
        var (verifier, challenge) = GeneratePkcePair();
        var code = await AuthorizeAndExtractCodeAsync(client, discovery, AuthorizationParameters(challenge));
        var tokens = await ExchangeCodeForTokensAsync(client, discovery, new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.AuthorizationCode,
            [TokenRequest.Parameters.Code] = code,
            [TokenRequest.Parameters.CodeVerifier] = verifier,
            [AuthorizationRequest.Parameters.RedirectUri] = TestConstants.RedirectUri,
            [ClientRequest.Parameters.ClientId] = ClientId,
            [ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret,
        });
        return tokens[token]!.GetValue<string>();
    }

    private static Dictionary<string, string> AuthorizationParameters(string challenge) => new()
    {
        [AuthorizationRequest.Parameters.ClientId] = ClientId,
        [AuthorizationRequest.Parameters.ResponseType] = ResponseTypes.Code,
        [AuthorizationRequest.Parameters.RedirectUri] = TestConstants.RedirectUri,
        [AuthorizationRequest.Parameters.Scope] = $"{Scopes.OpenId} {Scopes.OfflineAccess}",
        [AuthorizationRequest.Parameters.CodeChallenge] = challenge,
        [AuthorizationRequest.Parameters.CodeChallengeMethod] = CodeChallengeMethods.S256,
    };

    /// <summary>
    /// A host with a client that is sent every kind of signed JWT and may exchange any token.
    /// </summary>
    private WebApplicationFactory<Program> CreateHost()
    {
        var client = new ClientInfo(ClientId)
        {
            ClientSecrets =
            [
                new ClientSecret
                {
                    Sha512Hash = SHA512.HashData(Encoding.UTF8.GetBytes(TestConstants.ConfidentialClientSecret)),
                },
            ],
            TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretPost,
            AllowedGrantTypes = [GrantTypes.AuthorizationCode, GrantTypes.RefreshToken, GrantTypes.TokenExchange],
            RedirectUris = [new Uri(TestConstants.RedirectUri, UriKind.Absolute)],
            OfflineAccessAllowed = true,
            AllowCrossClientSubjectTokenExchange = true,
            UserInfoSignedResponseAlgorithm = SigningAlgorithms.RS256,
            IntrospectionSignedResponseAlgorithm = SigningAlgorithms.RS256,
            BackChannelLogout = new BackChannelLogoutOptions(new Uri("https://client.example.com/logout")),
        };

        return Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
            services.PostConfigure<OidcOptions>(options =>
            {
                options.ServiceTokens.AccessToken.Encrypt = false;
                options.Clients = [.. options.Clients, client];
            })));
    }

    private static async Task<(HttpClient Client, DiscoveryDocument Discovery)> EndpointsAsync(
        WebApplicationFactory<Program> host)
    {
        var client = host.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = TestServerAddress.BaseAddress,
        });
        return (client, await FetchDiscoveryAsync(client));
    }
}
