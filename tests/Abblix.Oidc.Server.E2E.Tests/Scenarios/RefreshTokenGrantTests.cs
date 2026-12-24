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
using Abblix.Jwt;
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
using Abblix.Oidc.Server.Features.Storages;
using Abblix.Oidc.Server.Features.Tokens;
using Abblix.Oidc.Server.Features.Tokens.Formatters;
using Abblix.Oidc.Server.Features.Tokens.Revocation;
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

    // RFC 6749 section 6 lists no redirect_uri for this grant, and section 3.2 has an unrecognized parameter ignored
    [Fact]
    public async Task A_redirect_uri_on_a_refresh_is_ignored()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var tokens = await ObtainConfidentialOfflineTokensAsync(client, discovery);

        using var response = await FormPostHelpers.PostFormAsync(client, discovery.TokenEndpoint, new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.RefreshToken,
            [TokenRequest.Parameters.RefreshToken] = RefreshTokenOf(tokens),
            [TokenRequest.Parameters.RedirectUri] = TestConstants.RedirectUri,
            [ClientRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
            [ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret,
        });

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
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
        var redeemAsync = await ObtainCodeAsync(client, discovery);

        var first = RefreshTokenOf(await ReadTokensAsync(await redeemAsync()));
        clock.Advance(TimeSpan.FromSeconds(30));
        var second = RefreshTokenOf(await ReadTokensAsync(await RefreshAsync(client, discovery, first)));
        await AssertRefusedAsync(ErrorCodes.InvalidGrant, await redeemAsync());

        // The refresh token the code was redeemed for has expired by now, and the renewed one has not
        clock.Advance(TimeSpan.FromHours(1) - TimeSpan.FromSeconds(15));
        await AssertRefusedAsync(ErrorCodes.InvalidGrant, await RefreshAsync(client, discovery, second));
    }

    /// <summary>
    /// A reused code ends the grant on the next attempt when the store fails on the first.
    /// </summary>
    [Fact]
    public async Task ReusedAuthorizationCode_EndsTheGrantAfterAStoreFailure()
    {
        var failure = new OneTimeFailure();
        await using var host = CreateHost(failure: failure);
        var (client, discovery) = await EndpointsAsync(host);
        var redeemAsync = await ObtainCodeAsync(client, discovery);
        var refreshToken = RefreshTokenOf(await ReadTokensAsync(await redeemAsync()));

        failure.Arm(OneTimeFailure.Revocation);
        await AssertFailsAsync(redeemAsync);
        Assert.False(failure.Armed);
        await AssertRefusedAsync(ErrorCodes.InvalidGrant, await redeemAsync());

        await AssertRefusedAsync(ErrorCodes.InvalidGrant, await RefreshAsync(client, discovery, refreshToken));
    }

    /// <summary>
    /// A refresh token is spent once every token of the response is issued, so a request that failed to issue one is
    /// served when repeated.
    /// </summary>
    [Theory]
    [InlineData(ClientId, OneTimeFailure.IdentityToken)]
    [InlineData(ClientId, OneTimeFailure.RefreshToken)]
    [InlineData(PublicReusingClientId, OneTimeFailure.IdentityToken)]
    public async Task RenewalThatFailedToIssueAToken_IsServedWhenRepeated(string clientId, string failing)
    {
        var failure = new OneTimeFailure();
        await using var host = CreateHost(failure: failure);
        var (client, discovery) = await EndpointsAsync(host);
        var refreshToken = RefreshTokenOf(await TokensAsync(client, discovery, clientId));

        failure.Arm(failing);
        await AssertFailsAsync(() => RefreshAsync(client, discovery, refreshToken, clientId));
        Assert.False(failure.Armed);

        var renewed = await ReadTokensAsync(await RefreshAsync(client, discovery, refreshToken, clientId));
        await ReadTokensAsync(await RefreshAsync(client, discovery, RefreshTokenOf(renewed), clientId));
    }

    /// <summary>
    /// The client's current absolute lifetime bounds the refresh tokens already issued to it, however they are used.
    /// </summary>
    [Theory]
    [InlineData(ClientId)]
    [InlineData(ReusingClientId)]
    public async Task ShortenedLifetime_BoundsTheRefreshTokensAlreadyIssued(string clientId)
    {
        var clock = new TestClock();
        await using var host = CreateHost(clock);
        var (client, discovery) = await EndpointsAsync(host);
        var refreshToken = RefreshTokenOf(await PasswordTokensAsync(client, discovery, clientId, OfflineScope));
        clock.Advance(TimeSpan.FromMinutes(20));
        await ReadTokensAsync(await ExchangeAsync(client, discovery, refreshToken, clientId));

        await using (var scope = host.Services.CreateAsyncScope())
        {
            var registered = await scope.ServiceProvider.GetRequiredService<IClientInfoProvider>()
                .TryFindClientAsync(clientId);
            registered!.RefreshToken = registered.RefreshToken with { AbsoluteExpiresIn = TimeSpan.FromMinutes(10) };
        }

        await AssertRefusedAsync(
            ErrorCodes.InvalidGrant, await RefreshAsync(client, discovery, refreshToken, clientId));
        await AssertRefusedAsync(
            ErrorCodes.InvalidRequest, await ExchangeAsync(client, discovery, refreshToken, clientId));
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
        var refreshToken = RefreshTokenOf(await TokensAsync(client, discovery, clientId));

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
        var refreshToken = RefreshTokenOf(await PublicClientTokensAsync(client, discovery));

        await AssertRefusedAsync(
            ErrorCodes.InvalidRequest,
            await ExchangeAsync(client, discovery, refreshToken, PublicReusingClientId));
    }

    /// <summary>
    /// Obtains an authorization code and returns its redemption.
    /// </summary>
    private static async Task<Func<Task<HttpResponseMessage>>> ObtainCodeAsync(
        HttpClient client, DiscoveryDocument discovery, string clientId = ClientId)
    {
        var (verifier, challenge) = GeneratePkcePair();
        var code = await AuthorizeAndExtractCodeAsync(client, discovery, new()
        {
            [AuthorizationRequest.Parameters.ClientId] = clientId,
            [AuthorizationRequest.Parameters.ResponseType] = ResponseTypes.Code,
            [AuthorizationRequest.Parameters.RedirectUri] = TestConstants.RedirectUri,
            [AuthorizationRequest.Parameters.Scope] = OfflineScope,
            [AuthorizationRequest.Parameters.CodeChallenge] = challenge,
            [AuthorizationRequest.Parameters.CodeChallengeMethod] = CodeChallengeMethods.S256,
        });
        return () => PostTokenAsync(client, discovery, GrantTypes.AuthorizationCode, new()
        {
            [ClientRequest.Parameters.ClientId] = clientId,
            [TokenRequest.Parameters.Code] = code,
            [TokenRequest.Parameters.CodeVerifier] = verifier,
            [AuthorizationRequest.Parameters.RedirectUri] = TestConstants.RedirectUri,
        });
    }

    /// <summary>
    /// The request ends in a server fault, which the test server raises or answers as the pipeline decides.
    /// </summary>
    private static async Task AssertFailsAsync(Func<Task<HttpResponseMessage>> requestAsync)
    {
        try
        {
            using var response = await requestAsync();
            Assert.Equal(HttpStatusCode.InternalServerError, response.StatusCode);
        }
        catch (TimeoutException)
        {
            // Raised by OneTimeFailure
        }
    }

    // A public client does not use the password grant
    private static async Task<JsonObject> PublicClientTokensAsync(HttpClient client, DiscoveryDocument discovery)
    {
        var redeemAsync = await ObtainCodeAsync(client, discovery, PublicReusingClientId);
        return await ReadTokensAsync(await redeemAsync());
    }

    private static Task<JsonObject> TokensAsync(HttpClient client, DiscoveryDocument discovery, string clientId)
        => clientId == PublicReusingClientId
            ? PublicClientTokensAsync(client, discovery)
            : PasswordTokensAsync(client, discovery, clientId, OfflineScope);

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

    private WebApplicationFactory<Program> CreateHost(
        TestClock? clock = null, OneTimeFailure? failure = null) => Factory.WithWebHostBuilder(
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

            if (failure is not null)
            {
                services.AddSingleton(failure);
                services.Decorate<IIdentityTokenService, FailingIdentityTokenService>();
                services.Decorate<IAuthServiceJwtFormatter, FailingJwtFormatter>();
                services.Decorate<ITokenRegistry, FailingTokenRegistry>();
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
                    AllowedGrantTypes =
                        [GrantTypes.AuthorizationCode, GrantTypes.RefreshToken, GrantTypes.TokenExchange],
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

    /// <summary>
    /// Fails the armed operation once, as a dependency out of reach for a moment does.
    /// </summary>
    private sealed class OneTimeFailure
    {
        public const string IdentityToken = "identity token";
        public const string RefreshToken = "refresh token";
        public const string Revocation = "revocation";

        private string? _operation;

        public bool Armed => _operation is not null;

        public void Arm(string operation) => _operation = operation;

        public void ThrowOn(string operation)
        {
            if (_operation != operation)
                return;

            _operation = null;
            throw new TimeoutException(operation);
        }
    }

    private sealed class FailingIdentityTokenService(IIdentityTokenService inner, OneTimeFailure failure)
        : IIdentityTokenService
    {
        public Task<EncodedJsonWebToken?> CreateIdentityTokenAsync(
            AuthSession authSession,
            AuthorizationContext authContext,
            ClientInfo clientInfo,
            bool includeUserClaims,
            string? authorizationCode,
            string? accessToken,
            PushDeliveryBindings? pushBindings = null)
        {
            failure.ThrowOn(OneTimeFailure.IdentityToken);
            return inner.CreateIdentityTokenAsync(
                authSession, authContext, clientInfo, includeUserClaims, authorizationCode, accessToken, pushBindings);
        }
    }

    private sealed class FailingJwtFormatter(IAuthServiceJwtFormatter inner, OneTimeFailure failure)
        : IAuthServiceJwtFormatter
    {
        public Task<string> FormatAsync(JsonWebToken token) => throw new NotSupportedException();

        public Task<string> FormatAsync(JsonWebToken token, ServiceJwtEncryption encryption)
        {
            if (token.Header.Type == JwtTypes.RefreshToken)
                failure.ThrowOn(OneTimeFailure.RefreshToken);

            return inner.FormatAsync(token, encryption);
        }
    }

    private sealed class FailingTokenRegistry(ITokenRegistry inner, OneTimeFailure failure) : ITokenRegistry
    {
        public Task<JsonWebTokenStatus> GetStatusAsync(string jwtId) => inner.GetStatusAsync(jwtId);

        public Task SetStatusAsync(string jwtId, JsonWebTokenStatus status, DateTimeOffset expiresAt)
        {
            if (status == JsonWebTokenStatus.Revoked)
                failure.ThrowOn(OneTimeFailure.Revocation);

            return inner.SetStatusAsync(jwtId, status, expiresAt);
        }

        public Task<bool> TrySetStatusAsync(string jwtId, JsonWebTokenStatus status, DateTimeOffset expiresAt)
            => inner.TrySetStatusAsync(jwtId, status, expiresAt);
    }

    private sealed class AnyCredentialsAuthenticator(TimeProvider clock) : IUserCredentialsAuthenticator
    {
        public Task<Result<AuthorizedGrant, OidcError>> ValidateAsync(
            string userName, string password, AuthorizationContext context)
            => Task.FromResult<Result<AuthorizedGrant, OidcError>>(new AuthorizedGrant(
                new AuthSession(userName, Guid.NewGuid().ToString("N"), clock.GetUtcNow(), "local"), context));
    }
}
