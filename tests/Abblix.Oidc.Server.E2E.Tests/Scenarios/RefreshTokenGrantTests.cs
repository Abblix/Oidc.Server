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
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Internal;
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
    private const string ReusingClientId = "e2e-reusing";
    private const string PublicReusingClientId = "e2e-public-reusing";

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

    /// <summary>
    /// RFC 9700 section 4.14.2: presenting a superseded refresh token ends its grant, for the token issued last too,
    /// which lives past the superseded one.
    /// </summary>
    [Fact]
    public async Task SupersededRefreshToken_EndsTheGrantForGood()
    {
        var clock = new TestClock();
        await using var host = CreateHost(clock);
        var (client, discovery) = await EndpointsAsync(host);
        var superseded = RefreshTokenOf(await PasswordTokensAsync(client, discovery, ClientId, OfflineScope));

        clock.Advance(TimeSpan.FromMinutes(30));
        var active = RefreshTokenOf(await ReadTokensAsync(await RefreshAsync(client, discovery, superseded)));
        await AssertRefusedAsync(ErrorCodes.InvalidGrant, await RefreshAsync(client, discovery, superseded));

        // The superseded token, an hour long, has expired by now, and the active one has not
        clock.Advance(TimeSpan.FromMinutes(45));
        await AssertRefusedAsync(ErrorCodes.InvalidGrant, await RefreshAsync(client, discovery, active));
    }

    /// <summary>
    /// Revoking a refresh token ends the grant it stands for, as RFC 7009 section 2.1 allows, so the other refresh
    /// tokens of a client that may reuse them end with it.
    /// </summary>
    [Fact]
    public async Task RevokedRefreshToken_EndsTheOtherRefreshTokensOfItsGrant()
    {
        var clock = new TestClock();
        await using var host = CreateHost(clock);
        var (client, discovery) = await EndpointsAsync(host);
        var revoked = RefreshTokenOf(await PasswordTokensAsync(client, discovery, ReusingClientId, OfflineScope));

        clock.Advance(TimeSpan.FromMinutes(30));
        var remaining = RefreshTokenOf(
            await ReadTokensAsync(await RefreshAsync(client, discovery, revoked, ReusingClientId)));
        await RevokeAsync(client, discovery, revoked, ReusingClientId);

        clock.Advance(TimeSpan.FromMinutes(45));
        await AssertRefusedAsync(
            ErrorCodes.InvalidGrant, await RefreshAsync(client, discovery, remaining, ReusingClientId));
    }

    /// <summary>
    /// RFC 6749 section 4.1.2: a reused authorization code ends the tokens based on it, those its refresh token was
    /// renewed into since included.
    /// </summary>
    [Fact]
    public async Task ReusedAuthorizationCode_EndsTheRefreshTokensIssuedSince()
    {
        var clock = new TestClock();
        await using var host = CreateHost(clock);
        var (client, discovery) = await EndpointsAsync(host);
        var (verifier, challenge) = GeneratePkcePair();
        var code = await AuthorizeAndExtractCodeAsync(client, discovery, new()
        {
            [AuthorizationRequest.Parameters.ClientId] = ClientId,
            [AuthorizationRequest.Parameters.ResponseType] = ResponseTypes.Code,
            [AuthorizationRequest.Parameters.RedirectUri] = TestConstants.RedirectUri,
            [AuthorizationRequest.Parameters.Scope] = OfflineScope,
            [AuthorizationRequest.Parameters.CodeChallenge] = challenge,
            [AuthorizationRequest.Parameters.CodeChallengeMethod] = CodeChallengeMethods.S256,
        });
        Task<HttpResponseMessage> RedeemAsync() => PostTokenAsync(client, discovery, GrantTypes.AuthorizationCode, new()
        {
            [TokenRequest.Parameters.Code] = code,
            [TokenRequest.Parameters.CodeVerifier] = verifier,
            [AuthorizationRequest.Parameters.RedirectUri] = TestConstants.RedirectUri,
        });

        var first = RefreshTokenOf(await ReadTokensAsync(await RedeemAsync()));
        clock.Advance(TimeSpan.FromSeconds(30));
        var second = RefreshTokenOf(await ReadTokensAsync(await RefreshAsync(client, discovery, first)));
        await AssertRefusedAsync(ErrorCodes.InvalidGrant, await RedeemAsync());

        // The refresh token the code was redeemed for has expired by now, and the renewed one has not
        clock.Advance(TimeSpan.FromHours(1) - TimeSpan.FromSeconds(15));
        await AssertRefusedAsync(ErrorCodes.InvalidGrant, await RefreshAsync(client, discovery, second));
    }

    /// <summary>
    /// RFC 9700 section 4.14.2: of two requests renewing one refresh token at once, one is served, and the other is the
    /// replay it cannot be told from, which ends the grant, the token just issued included.
    /// </summary>
    [Fact]
    public async Task ConcurrentRenewals_ServeOneAndEndTheGrant()
    {
        await using var host = CreateHost();
        var (client, discovery) = await EndpointsAsync(host);

        for (var attempt = 0; attempt < 10; attempt++)
        {
            var refreshToken = RefreshTokenOf(await PasswordTokensAsync(client, discovery, ClientId, OfflineScope));

            var responses = await Task.WhenAll(
                Enumerable.Range(0, 4).Select(_ => Task.Run(() => RefreshAsync(client, discovery, refreshToken))));

            var served = Assert.Single(responses, response => response.IsSuccessStatusCode);
            foreach (var refused in responses.Where(response => response != served))
                await AssertRefusedAsync(ErrorCodes.InvalidGrant, refused);

            var renewed = RefreshTokenOf(await ReadTokensAsync(served));
            await AssertRefusedAsync(ErrorCodes.InvalidGrant, await RefreshAsync(client, discovery, renewed));
        }
    }

    /// <summary>
    /// RFC 9700 section 2.2.2: a public client's refresh token bound to no key rotates, whatever the client's reuse
    /// setting. A rotating token is spent for any scope the request names, and its successor keeps the whole scope.
    /// </summary>
    [Theory]
    [InlineData(ClientId, Scopes.OpenId)]
    [InlineData(PublicReusingClientId, Scopes.OpenId)]
    [InlineData(PublicReusingClientId, null)]
    public async Task RotatingRefreshToken_IsSpentByAnyRenewal(string clientId, string? scope)
    {
        await using var host = CreateHost();
        var (client, discovery) = await EndpointsAsync(host);
        var refreshToken = RefreshTokenOf(await PasswordTokensAsync(client, discovery, clientId, OfflineScope));

        var renewed = await ReadTokensAsync(await RefreshAsync(client, discovery, refreshToken, clientId, scope));
        Assert.Equal(scope ?? OfflineScope, renewed[TokenRequest.Parameters.Scope]!.GetValue<string>());

        var again = await ReadTokensAsync(
            await RefreshAsync(client, discovery, RefreshTokenOf(renewed), clientId));
        Assert.Equal(OfflineScope, again[TokenRequest.Parameters.Scope]!.GetValue<string>());

        await AssertRefusedAsync(
            ErrorCodes.InvalidGrant, await RefreshAsync(client, discovery, refreshToken, clientId));
    }

    /// <summary>
    /// A confidential client's reuse setting is followed, by a renewal naming a narrower scope too.
    /// </summary>
    [Fact]
    public async Task ReusableRefreshToken_IsNotSpent()
    {
        await using var host = CreateHost();
        var (client, discovery) = await EndpointsAsync(host);
        var refreshToken = RefreshTokenOf(
            await PasswordTokensAsync(client, discovery, ReusingClientId, OfflineScope));

        var narrowed = await ReadTokensAsync(
            await RefreshAsync(client, discovery, refreshToken, ReusingClientId, Scopes.OpenId));
        Assert.Null(narrowed[TokenRequest.Parameters.RefreshToken]);

        for (var renewal = 0; renewal < 2; renewal++)
            await ReadTokensAsync(await RefreshAsync(client, discovery, refreshToken, ReusingClientId));
    }

    /// <summary>
    /// An exchange issues no refresh token to replace the presented one, so a token that must rotate is not exchanged.
    /// </summary>
    [Fact]
    public async Task PublicClientsUnboundRefreshToken_IsNotExchanged()
    {
        await using var host = CreateHost();
        var (client, discovery) = await EndpointsAsync(host);
        var refreshToken = RefreshTokenOf(
            await PasswordTokensAsync(client, discovery, PublicReusingClientId, OfflineScope));

        await AssertRefusedAsync(
            ErrorCodes.InvalidRequest,
            await ExchangeAsync(client, discovery, refreshToken, PublicReusingClientId));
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
        HttpClient client,
        DiscoveryDocument discovery,
        string refreshToken,
        string clientId = ClientId,
        string? scope = null)
    {
        var form = new Dictionary<string, string>
        {
            [ClientRequest.Parameters.ClientId] = clientId,
            [TokenRequest.Parameters.RefreshToken] = refreshToken,
        };
        if (scope is not null)
            form[TokenRequest.Parameters.Scope] = scope;

        return PostTokenAsync(client, discovery, GrantTypes.RefreshToken, form);
    }

    private static async Task RevokeAsync(
        HttpClient client, DiscoveryDocument discovery, string refreshToken, string clientId)
    {
        using var response = await FormPostHelpers.PostFormAsync(client, discovery.RevocationEndpoint!, new Dictionary<string, string>
        {
            [RevocationRequest.Parameters.Token] = refreshToken,
            [ClientRequest.Parameters.ClientId] = clientId,
            [ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret,
        });
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    private static Task<HttpResponseMessage> ExchangeAsync(
        HttpClient client, DiscoveryDocument discovery, string refreshToken, string clientId = ClientId)
        => PostTokenAsync(client, discovery, GrantTypes.TokenExchange, new()
        {
            [ClientRequest.Parameters.ClientId] = clientId,
            [TokenRequest.Parameters.SubjectToken] = refreshToken,
            [TokenRequest.Parameters.SubjectTokenType] = TokenExchangeTokenTypes.RefreshToken,
        });

    private static Task<HttpResponseMessage> PostTokenAsync(
        HttpClient client, DiscoveryDocument discovery, string grantType, Dictionary<string, string> form)
    {
        form[TokenRequest.Parameters.GrantType] = grantType;
        form.TryAdd(ClientRequest.Parameters.ClientId, ClientId);
        if (form[ClientRequest.Parameters.ClientId] != PublicReusingClientId)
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
    {
        var refreshToken = tokens[TokenRequest.Parameters.RefreshToken];
        Assert.NotNull(refreshToken);
        return refreshToken.GetValue<string>();
    }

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

    private WebApplicationFactory<Program> CreateHost(TestClock? clock = null) => Factory.WithWebHostBuilder(
        builder => builder.ConfigureTestServices(services =>
        {
            services.AddSingleton<IUserCredentialsAuthenticator, AnyCredentialsAuthenticator>();
            services.Decompose<IAuthorizationGrantHandler>()
                .AddLast(ServiceDescriptor.Singleton<IAuthorizationGrantHandler, PasswordGrantHandler>());
            if (clock is not null)
            {
                services.Replace(ServiceDescriptor.Singleton<TimeProvider>(clock));
                services.Configure<MemoryDistributedCacheOptions>(options => options.Clock = clock);
            }

            services.PostConfigure<OidcOptions>(options => options.Clients =
            [
                .. options.Clients,
                Client(ClientId),
                Client(OnlineClientId, offlineAccessAllowed: false),
                Client(ReusingClientId) with { RefreshToken = new RefreshTokenOptions { AllowReuse = true } },
                Client(PublicReusingClientId) with
                {
                    ClientSecrets = [],
                    TokenEndpointAuthMethod = ClientAuthenticationMethods.None,
                    RefreshToken = new RefreshTokenOptions { AllowReuse = true },
                },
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

    /// <summary>
    /// The clock of the server and of its token records, moved by the test.
    /// </summary>
    private sealed class TestClock : TimeProvider, ISystemClock
    {
        private TimeSpan _offset;

        public DateTimeOffset UtcNow => GetUtcNow();

        public override DateTimeOffset GetUtcNow() => base.GetUtcNow() + _offset;

        public void Advance(TimeSpan by) => _offset += by;
    }

    private sealed class AnyCredentialsAuthenticator(TimeProvider clock) : IUserCredentialsAuthenticator
    {
        public Task<Result<AuthorizedGrant, OidcError>> ValidateAsync(
            string userName, string password, AuthorizationContext context)
            => Task.FromResult<Result<AuthorizedGrant, OidcError>>(new AuthorizedGrant(
                new AuthSession(userName, Guid.NewGuid().ToString("N"), clock.GetUtcNow(), "local"), context));
    }
}
