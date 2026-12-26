// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using System.Web;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Endpoints;
using Abblix.Oidc.Server.Endpoints.Token.Grants;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Consents;
using Abblix.Oidc.Server.Features.ImplicitFlow;
using Abblix.Oidc.Server.Features.JwtBearer;
using Abblix.Oidc.Server.Features.MultiTenancy;
using Abblix.Oidc.Server.Features.TokenExchange;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Features.UserInfo;
using Abblix.Oidc.Server.MinimalApi;
using Abblix.Oidc.Server.Model;
using Abblix.Utils;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;

namespace Abblix.Oidc.Server.MultiTenancy.E2E.Tests;

// The host's IUserInfoProvider answering null is its word that the user is unknown or is no longer issued tokens.
public sealed class TokensForAKnownUserTests
{
    private const string Host = "https://auth.example.com";
    private const string TokenPath = "/connect/token";
    private const string ClientId = "known-user-client";
    private const string ClientSecret = "known-user-client-secret";
    private const string RedirectUri = "https://client.example.com/callback";
    private const string AssertionIssuer = "https://idp.example.com";
    private const string AssertionSubject = "partner-user";
    private const string Api = "api";
    private const string ApiAndOffline = Api + " " + Scopes.OfflineAccess;
    private const string OpenIdAndOffline = Scopes.OpenId + " " + Scopes.OfflineAccess;

    private static readonly RsaJsonWebKey AssertionKey = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature);

    // Without openid no ID token is issued, so the user is asked about for the access token alone.
    [Theory]
    [InlineData(ApiAndOffline)]
    [InlineData(OpenIdAndOffline)]
    public async Task ARefresh_IsAnsweredWithTokensOnlyWhileTheHostKnowsTheUser(string scope)
    {
        var users = new HostUsers();
        await using var app = await StartAsync(users);
        var refreshToken = await RefreshTokenOf(await RedeemAsync(app, await CodeAsync(app, scope)));

        users.Known = false;
        await AssertRefusedAsync(await RefreshAsync(app, refreshToken), ErrorCodes.InvalidGrant);

        // The refusal spends nothing, so a user the host knows again keeps the sign-in.
        users.Known = true;
        using var refreshed = await RefreshAsync(app, refreshToken);
        Assert.Equal(HttpStatusCode.OK, refreshed.StatusCode);
    }

    [Theory]
    [InlineData(Api)]
    [InlineData(Scopes.OpenId)]
    public async Task ACode_IsRedeemedOnlyWhileTheHostKnowsTheUser(string scope)
    {
        var users = new HostUsers();
        await using var app = await StartAsync(users);
        var code = await CodeAsync(app, scope);

        users.Known = false;
        await AssertRefusedAsync(await RedeemAsync(app, code), ErrorCodes.InvalidGrant);

        users.Known = true;
        using var redeemed = await RedeemAsync(app, code);
        Assert.Equal(HttpStatusCode.OK, redeemed.StatusCode);
    }

    // RFC 8693 section 2.2.2 answers a subject token unacceptable for any reason with invalid_request.
    [Fact]
    public async Task AnExchangeOfTheUsersToken_IsAnsweredOnlyWhileTheHostKnowsTheUser()
    {
        var users = new HostUsers();
        await using var app = await StartAsync(users);
        var accessToken = await AccessTokenOf(await RedeemAsync(app, await CodeAsync(app, Api)));

        using var exchanged = await ExchangeAsync(app, accessToken);
        Assert.Equal(HttpStatusCode.OK, exchanged.StatusCode);

        users.Known = false;
        await AssertRefusedAsync(await ExchangeAsync(app, accessToken), ErrorCodes.InvalidRequest);
    }

    [Theory]
    [InlineData(ResponseTypes.Token)]
    [InlineData(ResponseTypes.IdToken)]
    [InlineData(ResponseTypes.Code + " " + ResponseTypes.Token)]
    public async Task TokensInTheAuthorizationResponse_AreIssuedOnlyWhileTheHostKnowsTheUser(string responseType)
    {
        var users = new HostUsers();
        await using var app = await StartAsync(users);

        Assert.Null((await AuthorizeAsync(app, responseType, Scopes.OpenId))[ErrorResponse.Parameters.Error]);

        users.Known = false;
        var refused = await AuthorizeAsync(app, responseType, Scopes.OpenId);

        Assert.Equal(ErrorCodes.AccessDenied, refused[ErrorResponse.Parameters.Error]);
        Assert.Null(refused["access_token"]);
        Assert.Null(refused["code"]);
    }

    // The client stands behind its own token, and a host may not even be able to read its identifier as a user's.
    [Fact]
    public async Task AClientsOwnToken_AndItsExchange_AskNothingAboutAUser()
    {
        var users = new HostUsers { Known = false };
        await using var app = await StartAsync(users);

        var accessToken = await AccessTokenOf(await PostAsync(app, new()
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.ClientCredentials,
            [TokenRequest.Parameters.Scope] = Api,
        }));
        using var exchanged = await ExchangeAsync(app, accessToken);

        Assert.Equal(HttpStatusCode.OK, exchanged.StatusCode);
        Assert.Empty(users.AskedAbout);
    }

    // The trusted issuer vouches for a subject the host may never have heard of, and the tokens derived from the grant
    // rest on the same word.
    [Fact]
    public async Task AnAssertionsSubject_IsVouchedForByItsIssuer_WhenTheGrantIsRefreshedOrExchangedToo()
    {
        var users = new HostUsers { Known = false };
        await using var app = await StartAsync(users);

        using var granted = await AssertAsync(app, await IssueAssertionAsync(app));
        Assert.Equal(HttpStatusCode.OK, granted.StatusCode);
        var tokens = await ReadAsync(granted);

        using var exchanged = await ExchangeAsync(app, tokens[TokenResponse.Parameters.AccessToken]!.GetValue<string>());
        Assert.Equal(HttpStatusCode.OK, exchanged.StatusCode);

        using var refreshed = await RefreshAsync(app, tokens[TokenResponse.Parameters.RefreshToken]!.GetValue<string>());
        Assert.Equal(HttpStatusCode.OK, refreshed.StatusCode);
        Assert.Empty(users.AskedAbout);
    }

    // The host's own user may sign in through the provider whose assertions the host also trusts, and stays the host's.
    [Fact]
    public async Task AUserSignedInThroughATrustedIssuer_IsStillTheHostsToAnswerFor()
    {
        var users = new HostUsers();
        await using var app = await StartAsync(users, signedInThrough: AssertionIssuer);
        var tokens = await ReadAsync(await RedeemAsync(app, await CodeAsync(app, ApiAndOffline)));

        users.Known = false;

        await AssertRefusedAsync(
            await RefreshAsync(app, tokens[TokenResponse.Parameters.RefreshToken]!.GetValue<string>()),
            ErrorCodes.InvalidGrant);
        await AssertRefusedAsync(
            await ExchangeAsync(app, tokens[TokenResponse.Parameters.AccessToken]!.GetValue<string>()),
            ErrorCodes.InvalidRequest);
    }

    // A host that puts its own user in place of the assertion's subject answers for that user at every step.
    [Fact]
    public async Task AnAssertionOpeningASessionOfTheHostsUser_IsAnsweredOnlyWhileTheHostKnowsTheUser()
    {
        var users = new HostUsers();
        await using var app = await StartAsync(users, grantFactory: new HostUserGrantFactory("alice"));

        users.Known = false;
        await AssertRefusedAsync(await AssertAsync(app, await IssueAssertionAsync(app)), ErrorCodes.InvalidGrant);

        users.Known = true;
        var refreshToken = await RefreshTokenOf(await AssertAsync(app, await IssueAssertionAsync(app)));

        users.Known = false;
        await AssertRefusedAsync(await RefreshAsync(app, refreshToken), ErrorCodes.InvalidGrant);
        Assert.All(users.AskedAbout, subject => Assert.Equal("alice", subject));
    }

    // A user of the host may carry the very identifier the issuer uses, so the identity provider tells them apart.
    [Fact]
    public async Task AHostsUserSharingTheAssertionsSubject_IsStillTheHostsToAnswerFor()
    {
        var users = new HostUsers { Known = false };
        await using var app = await StartAsync(users, grantFactory: new HostUserGrantFactory(AssertionSubject, "local"));

        await AssertRefusedAsync(await AssertAsync(app, await IssueAssertionAsync(app)), ErrorCodes.InvalidGrant);
    }

    // AddAuthorizationGrant is open to the library's own handlers too, and the library adds this one again later.
    [Fact]
    public async Task AHandlerTheHostRegisteredFirst_AsksTheHostsFactory()
    {
        await using var app = await StartAsync(
            new HostUsers(), grantFactory: new HostUserGrantFactory(user: null), registersHandlerFirst: true);

        await AssertRefusedAsync(await AssertAsync(app, await IssueAssertionAsync(app)), ErrorCodes.InvalidGrant);
    }

    [Fact]
    public async Task AHandlerTheHostRegisteredFirst_RemembersTheAssertionsSession()
    {
        await using var app = await StartAsync(new HostUsers { Known = false }, registersHandlerFirst: true);
        var refreshToken = await RefreshTokenOf(await AssertAsync(app, await IssueAssertionAsync(app)));

        using var refreshed = await RefreshAsync(app, refreshToken);

        Assert.Equal(HttpStatusCode.OK, refreshed.StatusCode);
    }

    // RFC 7523 section 3 lets the server refuse a repeated jti, and that is not left to the host's factory.
    [Fact]
    public async Task AnAssertionTheHostsFactoryAccepted_IsStillAcceptedOnce()
    {
        await using var app = await StartAsync(new HostUsers(), grantFactory: new HostUserGrantFactory("alice"));
        var assertion = await IssueAssertionAsync(app);

        using var first = await AssertAsync(app, assertion);
        Assert.Equal(HttpStatusCode.OK, first.StatusCode);
        await AssertRefusedAsync(await AssertAsync(app, assertion), ErrorCodes.InvalidGrant);
    }

    [Fact]
    public async Task AnAssertionTheHostsFactoryRefuses_IsAnsweredWithItsError()
    {
        await using var app = await StartAsync(new HostUsers(), grantFactory: new HostUserGrantFactory(user: null));

        await AssertRefusedAsync(await AssertAsync(app, await IssueAssertionAsync(app)), ErrorCodes.InvalidGrant);
    }

    // A host keeping its users to itself registers no provider and is still served.
    [Fact]
    public async Task WithNoProviderRegistered_TheUsersTokensAreIssued()
    {
        await using var app = await StartAsync(users: null);

        var refreshToken = await RefreshTokenOf(await RedeemAsync(app, await CodeAsync(app, ApiAndOffline)));
        using var refreshed = await RefreshAsync(app, refreshToken);

        Assert.Equal(HttpStatusCode.OK, refreshed.StatusCode);
    }

    private static async Task<WebApplication> StartAsync(
        HostUsers? users, string signedInThrough = "local", IJwtBearerGrantFactory? grantFactory = null,
        bool registersHandlerFirst = false)
    {
        await TestLicense.Loaded;

        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Services.AddDistributedMemoryCache();
        builder.Services.AddMemoryCache();
        builder.Services.AddAuthentication().AddCookie();
        builder.Services.AddAuthorization();
        builder.Services.AddConsentGrantedForEveryClient();
        builder.Services.AddTokenExchangeGrant();
        builder.Services.EnableImplicitFlow();
        builder.Services.AddSingleton<IJwtBearerIssuerProvider, InlineKeyIssuerProvider>();
        if (users is not null)
            builder.Services.AddSingleton<IUserInfoProvider>(users);
        if (registersHandlerFirst)
            builder.Services.AddAuthorizationGrant<JwtBearerGrantHandler>();
        if (grantFactory is not null)
            builder.Services.AddSingleton(grantFactory);

        builder.Services.AddOidcServices(options =>
        {
            options.EnabledEndpoints = OidcEndpoints.Base;
            options.JwtBearer = new JwtBearerOptions
            {
                TrustedIssuers = [new TrustedIssuer { Issuer = AssertionIssuer, JwksUri = new Uri(AssertionIssuer + "/jwks") }],
            };
            options.Tenants.Add(new TenantDefinition
            {
                Id = "acme",
                Issuer = new Uri(Host),
                LoginUri = new Uri("/login", UriKind.Relative),
                SigningKeys = [JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature)],
                Scopes = [new ScopeDefinition(Api)],
                Clients = [Client()],
            });
        });
        builder.Services.Replace(ServiceDescriptor.Singleton<IAuthSessionService>(
            provider => new SignedInUser(provider.GetRequiredService<TimeProvider>(), signedInThrough)));

        var app = builder.Build();
        app.UseCors();
        app.UseAuthorization();
        app.MapOidcEndpoints();
        await app.StartAsync(TestContext.Current.CancellationToken);
        return app;
    }

    private static ClientInfo Client() => new(ClientId)
    {
        ClientSecrets = [new ClientSecret { Sha512Hash = SHA512.HashData(Encoding.UTF8.GetBytes(ClientSecret)) }],
        TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretPost,
        PkceRequired = false,
        OfflineAccess = OfflineAccess.Allowed,
        RedirectUris = [new Uri(RedirectUri)],
        AllowedResponseTypes =
        [
            [ResponseTypes.Code], [ResponseTypes.Token], [ResponseTypes.IdToken], [ResponseTypes.Code, ResponseTypes.Token],
        ],
        AllowedGrantTypes =
        [
            GrantTypes.AuthorizationCode, GrantTypes.Implicit, GrantTypes.RefreshToken, GrantTypes.ClientCredentials,
            GrantTypes.TokenExchange, GrantTypes.JwtBearer,
        ],
        TokenExchangeAllowedSubjectTokenTypes = [new Uri(TokenExchangeTokenTypes.AccessToken)],
    };

    private static async Task<string> CodeAsync(WebApplication app, string scope)
        => (await AuthorizeAsync(app, ResponseTypes.Code, scope))["code"]
           ?? throw new InvalidOperationException("The authorization endpoint answered with no code.");

    private static async Task<System.Collections.Specialized.NameValueCollection> AuthorizeAsync(
        WebApplication app, string responseType, string scope)
    {
        var query = HttpUtility.ParseQueryString(string.Empty);
        query[AuthorizationRequest.Parameters.ClientId] = ClientId;
        query[AuthorizationRequest.Parameters.ResponseType] = responseType;
        query[AuthorizationRequest.Parameters.RedirectUri] = RedirectUri;
        query[AuthorizationRequest.Parameters.Scope] = scope;
        query[AuthorizationRequest.Parameters.Nonce] = "nonce";

        using var http = ClientOf(app);
        using var response = await http.GetAsync($"/connect/authorize?{query}", TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.SeeOther, response.StatusCode);
        var location = response.Headers.Location!;
        Assert.StartsWith(RedirectUri, location.OriginalString);
        return HttpUtility.ParseQueryString(location.Fragment is { Length: > 1 } fragment ? fragment[1..] : location.Query);
    }

    private static Task<HttpResponseMessage> RedeemAsync(WebApplication app, string code) => PostAsync(app, new()
    {
        [TokenRequest.Parameters.GrantType] = GrantTypes.AuthorizationCode,
        [TokenRequest.Parameters.Code] = code,
        [TokenRequest.Parameters.RedirectUri] = RedirectUri,
    });

    private static Task<HttpResponseMessage> RefreshAsync(WebApplication app, string refreshToken) => PostAsync(app, new()
    {
        [TokenRequest.Parameters.GrantType] = GrantTypes.RefreshToken,
        [TokenRequest.Parameters.RefreshToken] = refreshToken,
    });

    private static Task<HttpResponseMessage> AssertAsync(WebApplication app, string assertion) => PostAsync(app, new()
    {
        [TokenRequest.Parameters.GrantType] = GrantTypes.JwtBearer,
        [TokenRequest.Parameters.Assertion] = assertion,
        [TokenRequest.Parameters.Scope] = ApiAndOffline,
    });

    private static Task<HttpResponseMessage> ExchangeAsync(WebApplication app, string accessToken) => PostAsync(app, new()
    {
        [TokenRequest.Parameters.GrantType] = GrantTypes.TokenExchange,
        ["subject_token"] = accessToken,
        ["subject_token_type"] = TokenExchangeTokenTypes.AccessToken,
    });

    private static async Task<HttpResponseMessage> PostAsync(WebApplication app, Dictionary<string, string> form)
    {
        form[ClientRequest.Parameters.ClientId] = ClientId;
        form[ClientRequest.Parameters.ClientSecret] = ClientSecret;

        using var http = ClientOf(app);
        using var content = new FormUrlEncodedContent(form);
        return await http.PostAsync(TokenPath, content, TestContext.Current.CancellationToken);
    }

    private static HttpClient ClientOf(WebApplication app)
    {
        var http = app.GetTestClient();
        http.BaseAddress = new Uri(Host);
        return http;
    }

    private static async Task<JsonNode> ReadAsync(HttpResponseMessage response)
        => JsonNode.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))!;

    private static Task<string> AccessTokenOf(HttpResponseMessage response)
        => TokenOf(response, TokenResponse.Parameters.AccessToken);

    private static Task<string> RefreshTokenOf(HttpResponseMessage response)
        => TokenOf(response, TokenResponse.Parameters.RefreshToken);

    private static async Task<string> TokenOf(HttpResponseMessage response, string name)
    {
        using (response)
        {
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            return (await ReadAsync(response))[name]!.GetValue<string>();
        }
    }

    private static async Task AssertRefusedAsync(HttpResponseMessage response, string error)
    {
        using (response)
        {
            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
            Assert.Equal(error, await ErrorResponseReader.ErrorCodeOf(response));
        }
    }

    private static async Task<string> IssueAssertionAsync(WebApplication app)
    {
        var now = TimeProvider.System.GetUtcNow();
        return await app.Services.GetRequiredService<IJsonWebTokenCreator>().IssueAsync(
            new JsonWebToken
            {
                Header = { Algorithm = SigningAlgorithms.RS256, KeyId = AssertionKey.KeyId },
                Payload =
                {
                    Issuer = AssertionIssuer,
                    Subject = AssertionSubject,
                    Audiences = [Host],
                    JwtId = Guid.NewGuid().ToString("N"),
                    IssuedAt = now,
                    ExpiresAt = now.AddMinutes(5),
                },
            },
            AssertionKey);
    }

    private sealed class HostUsers : IUserInfoProvider
    {
        private readonly ConcurrentQueue<string> _askedAbout = new();

        public bool Known { get; set; } = true;

        public IEnumerable<string> AskedAbout => _askedAbout;

        public Task<JsonObject?> GetUserInfoAsync(
            TenantDefinition tenant, AuthSession authSession, IEnumerable<string> requestedClaims)
        {
            _askedAbout.Enqueue(authSession.Subject);
            return Task.FromResult(Known ? new JsonObject() : null);
        }
    }

    // Opens a session of the host's own user for any assertion, or refuses it when there is none.
    private sealed class HostUserGrantFactory(string? user, string identityProvider = AssertionIssuer) : IJwtBearerGrantFactory
    {
        public Task<Result<AuthorizedGrant, OidcError>> CreateAsync(
            TenantDefinition tenant,
            JwtBearerValidationContext assertion,
            TokenRequest request,
            ClientInfo clientInfo,
            CancellationToken cancellationToken)
            => Task.FromResult<Result<AuthorizedGrant, OidcError>>(user is null
                ? new OidcError(ErrorCodes.InvalidGrant, "The host has no user for this subject")
                : new AuthorizedGrant(
                    new AuthSession(user, Guid.NewGuid().ToString("N"), TimeProvider.System.GetUtcNow(), identityProvider),
                    new AuthorizationContext(clientInfo.ClientId, request.Scope, null, request.Resources)));
    }

    // Holds the assertion key in memory in place of the issuer's JWKS URI.
    private sealed class InlineKeyIssuerProvider(IOptionsMonitor<OidcOptions> options) : IJwtBearerIssuerProvider
    {
        public JwtBearerOptions Options => options.CurrentValue.JwtBearer;

        public Task<bool> IsTrustedIssuerAsync(TenantDefinition tenant, string issuer)
            => Task.FromResult(issuer == AssertionIssuer);

        public Task<TrustedIssuer?> GetTrustedIssuerAsync(TenantDefinition tenant, string issuer)
            => Task.FromResult(Options.TrustedIssuers.FirstOrDefault(trusted => trusted.Issuer == issuer));

        public IAsyncEnumerable<JsonWebKey> GetSigningKeysAsync(
            TenantDefinition tenant, string issuer, bool refetch = false)
            => (issuer == AssertionIssuer
                ? new JsonWebKey[] { AssertionKey.Sanitize(includePrivateKeys: false) }
                : []).ToAsyncEnumerable();
    }
}
