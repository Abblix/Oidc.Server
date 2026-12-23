// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Abblix.DependencyInjection;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Common.Interfaces;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.Model;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Endpoints.Token.Grants;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Model;
using Abblix.Utils;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Xunit;
using ResponseParameters = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

/// <summary>
/// Which clients are issued refresh tokens, and how long the grant behind one lives.
/// </summary>
public class RefreshTokenGrantTests(TestFactory factory) : TestBase(factory)
{
    private const string ClientId = "e2e-refresh";
    private const string OnlineClientId = "e2e-online";

    private const string OfflineScope = $"{Scopes.OpenId} {Scopes.OfflineAccess}";

    /// <summary>
    /// OpenID Connect Core 1.0 section 11: offline_access asks for a refresh token, which only a client allowed
    /// offline access receives, whichever grant carried the scope.
    /// </summary>
    [Theory]
    [InlineData(ClientId, true)]
    [InlineData(OnlineClientId, false)]
    public async Task OfflineAccess_IsGrantedOnlyToAClientAllowedIt(string clientId, bool allowed)
    {
        await using var host = CreateHost();
        var (client, discovery) = await EndpointsAsync(host);

        var tokens = await PasswordTokensAsync(client, discovery, clientId, OfflineScope);

        Assert.Equal(allowed, tokens[TokenRequest.Parameters.RefreshToken] is not null);
        Assert.Equal(allowed ? OfflineScope : Scopes.OpenId, tokens[TokenRequest.Parameters.Scope]!.GetValue<string>());
    }

    [Fact]
    public async Task WithdrawingOfflineAccess_EndsTheRefreshTokensAlreadyIssued()
    {
        await using var host = CreateHost();
        var (client, discovery) = await EndpointsAsync(host);
        var refreshToken = RefreshTokenOf(await PasswordTokensAsync(client, discovery, ClientId, OfflineScope));

        // Exchanged while the permission lasts, so the refusal below is the withdrawal's
        await ReadTokensAsync(await ExchangeAsync(client, discovery, refreshToken));

        await using (var scope = host.Services.CreateAsyncScope())
        {
            var registered = await scope.ServiceProvider.GetRequiredService<IClientInfoProvider>()
                .TryFindClientAsync(ClientId);
            registered!.OfflineAccessAllowed = false;
        }

        await AssertRefusedAsync(ErrorCodes.InvalidRequest, await ExchangeAsync(client, discovery, refreshToken));
        await AssertRefusedAsync(ErrorCodes.InvalidGrant, await RefreshAsync(client, discovery, refreshToken));
    }

    private static async Task<JsonObject> PasswordTokensAsync(
        HttpClient client, DiscoveryDocument discovery, string clientId, string scope)
        => await ReadTokensAsync(await PostTokenAsync(client, discovery, GrantTypes.Password, new()
        {
            [ClientRequest.Parameters.ClientId] = clientId,
            [TokenRequest.Parameters.Username] = "user",
            [TokenRequest.Parameters.Password] = "password",
            [TokenRequest.Parameters.Scope] = scope,
        }));

    private static Task<HttpResponseMessage> RefreshAsync(
        HttpClient client, DiscoveryDocument discovery, string refreshToken)
        => PostTokenAsync(client, discovery, GrantTypes.RefreshToken, new()
        {
            [TokenRequest.Parameters.RefreshToken] = refreshToken,
        });

    private static Task<HttpResponseMessage> ExchangeAsync(
        HttpClient client, DiscoveryDocument discovery, string refreshToken)
        => PostTokenAsync(client, discovery, GrantTypes.TokenExchange, new()
        {
            [TokenRequest.Parameters.SubjectToken] = refreshToken,
            [TokenRequest.Parameters.SubjectTokenType] = TokenExchangeTokenTypes.RefreshToken,
        });

    private static Task<HttpResponseMessage> PostTokenAsync(
        HttpClient client, DiscoveryDocument discovery, string grantType, Dictionary<string, string> form)
    {
        form[TokenRequest.Parameters.GrantType] = grantType;
        form.TryAdd(ClientRequest.Parameters.ClientId, ClientId);
        form[ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret;
        return FormPostHelpers.PostFormAsync(client, discovery.TokenEndpoint, form);
    }

    private static async Task<JsonObject> ReadTokensAsync(HttpResponseMessage response)
    {
        var body = JsonNode.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))!;
        Assert.Null(body[ResponseParameters.Error]);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return body.AsObject();
    }

    private static string RefreshTokenOf(JsonObject tokens)
        => tokens[TokenRequest.Parameters.RefreshToken]!.GetValue<string>();

    private static async Task AssertRefusedAsync(string expectedError, HttpResponseMessage response)
    {
        var body = JsonNode.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))!;
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(expectedError, body[ResponseParameters.Error]!.GetValue<string>());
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

    private WebApplicationFactory<Program> CreateHost() => Factory.WithWebHostBuilder(
        builder => builder.ConfigureTestServices(services =>
        {
            services.AddSingleton<IUserCredentialsAuthenticator, AnyCredentialsAuthenticator>();
            services.Decompose<IAuthorizationGrantHandler>()
                .AddLast(ServiceDescriptor.Singleton<IAuthorizationGrantHandler, PasswordGrantHandler>());
            services.PostConfigure<OidcOptions>(options => options.Clients =
            [
                .. options.Clients,
                Client(ClientId),
                Client(OnlineClientId, offlineAccessAllowed: false),
            ]);
        }));

    private static ClientInfo Client(string clientId, bool offlineAccessAllowed = true) => new(clientId)
    {
        ClientSecrets =
        [
            new ClientSecret
            {
                Sha512Hash = SHA512.HashData(Encoding.UTF8.GetBytes(TestConstants.ConfidentialClientSecret)),
            },
        ],
        TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretPost,
        AllowedGrantTypes =
        [
            GrantTypes.AuthorizationCode,
            GrantTypes.RefreshToken,
            GrantTypes.Password,
            GrantTypes.TokenExchange,
        ],
        RedirectUris = [new Uri(TestConstants.RedirectUri, UriKind.Absolute)],
        OfflineAccessAllowed = offlineAccessAllowed,
    };

    private sealed class AnyCredentialsAuthenticator(TimeProvider clock) : IUserCredentialsAuthenticator
    {
        public Task<Result<AuthorizedGrant, OidcError>> ValidateAsync(
            string userName, string password, AuthorizationContext context)
            => Task.FromResult<Result<AuthorizedGrant, OidcError>>(new AuthorizedGrant(
                new AuthSession(userName, Guid.NewGuid().ToString("N"), clock.GetUtcNow(), "local"), context));
    }
}
