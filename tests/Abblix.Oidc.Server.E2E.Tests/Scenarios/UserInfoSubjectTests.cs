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
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.Model;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Endpoints.BackChannelAuthentication.Interfaces;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features;
using Abblix.Oidc.Server.Features.BackChannelAuthentication;
using Abblix.Oidc.Server.Features.BackChannelAuthentication.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.DeviceAuthorization.Interfaces;
using Abblix.Oidc.Server.Features.PairwiseIdentifiers;
using Abblix.Oidc.Server.Features.Tokens;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Model;
using Abblix.Utils;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Xunit;
using CibaParameters = Abblix.Oidc.Server.Model.BackChannelAuthenticationRequest.Parameters;
using CibaResponse = Abblix.Oidc.Server.Model.BackChannelAuthenticationSuccess.Parameters;
using DeviceResponse = Abblix.Oidc.Server.Model.DeviceAuthorizationResponse.Parameters;
using ResponseParameters = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

/// <summary>
/// OpenID Connect Core 1.0 section 5.3: the UserInfo endpoint "returns Claims about the authenticated End-User", so it
/// answers a token issued for one, whatever grant issued it, and refuses a token issued to the client itself.
/// </summary>
/// <remarks>
/// The client here is named like the end user, so nothing but the kind of token tells the two apart.
/// </remarks>
public class UserInfoSubjectTests(TestFactory factory) : TestBase(factory)
{
    private const string EndUser = "e2e-subject";
    private const string EndUserIdentityProvider = "e2e-test";
    private const string ClientId = EndUser;
    private const string BrokerClientId = "e2e-exchange-broker";
    private const string PairwiseClientId = "e2e-pairwise";

    [Fact]
    public async Task AClientCredentialsToken_IsRefused()
    {
        await using var host = CreateHost();
        var (client, discovery) = await EndpointsAsync(host);

        await AssertRefusedAsync(client, discovery, await ClientCredentialsTokenAsync(client, discovery));
    }

    /// <summary>
    /// RFC 8693 section 2.1: an exchanged token is about the subject token's subject, so it stays the client's own,
    /// whichever client exchanged it.
    /// </summary>
    [Theory]
    [InlineData(ClientId, TokenExchangeTokenTypes.AccessToken)]
    [InlineData(BrokerClientId, TokenExchangeTokenTypes.AccessToken)]
    [InlineData(BrokerClientId, TokenExchangeTokenTypes.Jwt)]
    public async Task AnExchangedClientCredentialsToken_IsRefused_AndKeepsIdp(
        string exchangingClientId, string subjectTokenType)
    {
        await using var host = CreateHost();
        var (client, discovery) = await EndpointsAsync(host);

        var token = await ExchangeAsync(
            client, discovery, await ClientCredentialsTokenAsync(client, discovery), subjectTokenType,
            exchangingClientId);

        await AssertRefusedAsync(client, discovery, token);
        Assert.Equal(
            GrantTypes.ClientCredentials, DecodeJwtPayload(token)[JwtClaimTypes.IdentityProvider]?.GetValue<string>());
    }

    /// <summary>
    /// An exchanged token may name this server as its identity provider, and its subject then tells whose it is.
    /// </summary>
    [Theory]
    [InlineData(ClientId)]
    [InlineData(PairwiseClientId)]
    public async Task ATokenNamingThisServerAsIdentityProvider_AndTheClientAsSubject_IsRefused(string clientId)
    {
        await using var host = CreateHost();
        var (client, discovery) = await EndpointsAsync(host);
        var token = await IssueAsync(host, clientId, TestConstants.Issuer, clientId);

        await AssertRefusedAsync(client, discovery, token);
        foreach (var exchangingClientId in new[] { clientId, BrokerClientId })
        {
            var exchanged = await ExchangeAsync(
                client, discovery, token, exchangingClientId: exchangingClientId);
            await AssertRefusedAsync(client, discovery, exchanged);
        }
    }

    /// <summary>
    /// The identity providers an end user's session names: the host's own, the issuer of a JWT bearer assertion, and
    /// this server for a token exchanged from an ID token.
    /// </summary>
    [Theory]
    [InlineData("local")]
    [InlineData("https://issuer.example.com")]
    [InlineData(TestConstants.Issuer)]
    public async Task AnEndUsersToken_IsAnswered_WhateverItsIdentityProvider(string identityProvider)
    {
        await using var host = CreateHost();
        var (client, discovery) = await EndpointsAsync(host);

        await AssertAnsweredAsync(
            client, discovery, await IssueAsync(host, "another-user", identityProvider), "another-user");
    }

    [Fact]
    public async Task TokensOfTheAuthorizationCodeRefreshAndExchangeGrants_AreAnswered()
    {
        await using var host = CreateHost();
        var (client, discovery) = await EndpointsAsync(host);

        var tokens = await AuthorizationCodeTokensAsync(client, discovery);
        var accessToken = AccessTokenOf(tokens);
        await AssertAnsweredAsync(client, discovery, accessToken);

        var refreshed = await TokenAsync(client, discovery, GrantTypes.RefreshToken, new()
        {
            [TokenRequest.Parameters.RefreshToken] = tokens[TokenRequest.Parameters.RefreshToken]!.GetValue<string>(),
        });
        await AssertAnsweredAsync(client, discovery, AccessTokenOf(refreshed));

        var exchanged = await ExchangeAsync(client, discovery, accessToken);
        Assert.Equal(
            EndUserIdentityProvider, DecodeJwtPayload(exchanged)[JwtClaimTypes.IdentityProvider]?.GetValue<string>());
        await AssertAnsweredAsync(client, discovery, exchanged);

        var exchangedRefreshToken = await ExchangeAsync(
            client, discovery, refreshed[TokenRequest.Parameters.RefreshToken]!.GetValue<string>(),
            TokenExchangeTokenTypes.RefreshToken);
        await AssertAnsweredAsync(client, discovery, exchangedRefreshToken);
    }

    [Fact]
    public async Task ATokenOfTheDeviceGrant_IsAnswered()
    {
        await using var host = CreateHost();
        var (client, discovery) = await EndpointsAsync(host);

        var started = await PostAsync(client, discovery.DeviceAuthorizationEndpoint!, new()
        {
            [TokenRequest.Parameters.Scope] = Scopes.OpenId,
        });
        var verification = host.Services.GetRequiredService<IUserCodeVerificationService>();
        Assert.True(await verification.ApproveAsync(
            started[DeviceResponse.UserCode]!.GetValue<string>(),
            new AuthorizedGrant(
                Session(EndUser, EndUserIdentityProvider),
                new AuthorizationContext(ClientId, [Scopes.OpenId], null))));

        var tokens = await TokenAsync(client, discovery, GrantTypes.DeviceAuthorization, new()
        {
            [TokenRequest.Parameters.DeviceCode] = started[DeviceResponse.DeviceCode]!.GetValue<string>(),
        });
        await AssertAnsweredAsync(client, discovery, AccessTokenOf(tokens));
    }

    [Fact]
    public async Task ATokenOfTheCibaGrant_IsAnswered()
    {
        await using var host = CreateHost();
        var (client, discovery) = await EndpointsAsync(host);

        var started = await PostAsync(client, discovery.BackChannelAuthenticationEndpoint!, new()
        {
            [CibaParameters.Scope] = Scopes.OpenId,
            [CibaParameters.LoginHint] = EndUser,
        });
        var requestId = started[CibaResponse.AuthenticationRequestId]!.GetValue<string>();
        await using (var scope = host.Services.CreateAsyncScope())
        {
            var stored = await scope.ServiceProvider.GetRequiredService<IBackChannelRequestStorage>()
                .TryGetAsync(requestId);
            Assert.NotNull(stored);
            stored.Status = BackChannelAuthenticationStatus.Authenticated;
            await scope.ServiceProvider.GetRequiredService<IAuthenticationCompletionHandler>()
                .CompleteAsync(requestId, stored, TimeSpan.FromMinutes(5));
        }

        var tokens = await TokenAsync(client, discovery, GrantTypes.Ciba, new()
        {
            [TokenRequest.Parameters.AuthenticationRequestId] = requestId,
        });
        await AssertAnsweredAsync(client, discovery, AccessTokenOf(tokens));
    }

    private static async Task<HttpResponseMessage> CallUserInfoAsync(
        HttpClient client, DiscoveryDocument discovery, string token)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, discovery.UserInfoEndpoint);
        request.Headers.Authorization = new AuthenticationHeaderValue(TokenTypes.Bearer, token);
        return await client.SendAsync(request, TestContext.Current.CancellationToken);
    }

    private static async Task AssertRefusedAsync(HttpClient client, DiscoveryDocument discovery, string token)
    {
        using var response = await CallUserInfoAsync(client, discovery, token);

        var body = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.True(response.StatusCode == HttpStatusCode.Unauthorized, $"{(int)response.StatusCode} {body}");
        Assert.Contains(
            response.Headers.WwwAuthenticate,
            challenge => challenge.Parameter?.Contains(ErrorCodes.InvalidToken, StringComparison.Ordinal) == true);
    }

    private static async Task AssertAnsweredAsync(
        HttpClient client, DiscoveryDocument discovery, string token, string subject = EndUser)
    {
        using var response = await CallUserInfoAsync(client, discovery, token);

        var body = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.True(response.StatusCode == HttpStatusCode.OK, $"{(int)response.StatusCode} {body}");
        Assert.Equal(subject, JsonNode.Parse(body)![IanaClaimTypes.Sub]!.GetValue<string>());
    }

    private static async Task<string> ClientCredentialsTokenAsync(HttpClient client, DiscoveryDocument discovery)
        => AccessTokenOf(await TokenAsync(client, discovery, GrantTypes.ClientCredentials, new()
        {
            [TokenRequest.Parameters.Scope] = Scopes.OpenId,
        }));

    private static async Task<string> ExchangeAsync(
        HttpClient client,
        DiscoveryDocument discovery,
        string subjectToken,
        string subjectTokenType = TokenExchangeTokenTypes.AccessToken,
        string exchangingClientId = ClientId)
        => AccessTokenOf(await TokenAsync(client, discovery, GrantTypes.TokenExchange, new()
        {
            [TokenRequest.Parameters.SubjectToken] = subjectToken,
            [TokenRequest.Parameters.SubjectTokenType] = subjectTokenType,
            [ClientRequest.Parameters.ClientId] = exchangingClientId,
        }));

    private static async Task<JsonObject> AuthorizationCodeTokensAsync(HttpClient client, DiscoveryDocument discovery)
    {
        var (verifier, challenge) = GeneratePkcePair();
        var code = await AuthorizeAndExtractCodeAsync(client, discovery, new()
        {
            [AuthorizationRequest.Parameters.ClientId] = ClientId,
            [AuthorizationRequest.Parameters.ResponseType] = ResponseTypes.Code,
            [AuthorizationRequest.Parameters.RedirectUri] = TestConstants.RedirectUri,
            [AuthorizationRequest.Parameters.Scope] = $"{Scopes.OpenId} {Scopes.OfflineAccess}",
            [AuthorizationRequest.Parameters.CodeChallenge] = challenge,
            [AuthorizationRequest.Parameters.CodeChallengeMethod] = CodeChallengeMethods.S256,
        });

        return await TokenAsync(client, discovery, GrantTypes.AuthorizationCode, new()
        {
            [TokenRequest.Parameters.Code] = code,
            [TokenRequest.Parameters.CodeVerifier] = verifier,
            [AuthorizationRequest.Parameters.RedirectUri] = TestConstants.RedirectUri,
        });
    }

    private static Task<JsonObject> TokenAsync(
        HttpClient client, DiscoveryDocument discovery, string grantType, Dictionary<string, string> form)
    {
        form[TokenRequest.Parameters.GrantType] = grantType;
        return PostAsync(client, discovery.TokenEndpoint, form);
    }

    private static async Task<JsonObject> PostAsync(HttpClient client, Uri endpoint, Dictionary<string, string> form)
    {
        form.TryAdd(ClientRequest.Parameters.ClientId, ClientId);
        form[ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret;

        using var response = await FormPostHelpers.PostFormAsync(client, endpoint, form);
        var body = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.True(response.IsSuccessStatusCode, $"{endpoint}: {(int)response.StatusCode} {body}");
        return JsonNode.Parse(body)!.AsObject();
    }

    private static string AccessTokenOf(JsonObject response)
        => response[ResponseParameters.AccessToken]!.GetValue<string>();

    /// <summary>
    /// Issues an access token for a session the test describes, through the service that issues every other one.
    /// </summary>
    private static async Task<string> IssueAsync(
        WebApplicationFactory<Program> host, string subject, string identityProvider, string clientId = ClientId)
    {
        await using var scope = host.Services.CreateAsyncScope();
        var client = await scope.ServiceProvider.GetRequiredService<IClientInfoProvider>().TryFindClientAsync(clientId);
        Assert.NotNull(client);

        var token = await scope.ServiceProvider.GetRequiredService<IAccessTokenService>().CreateAccessTokenAsync(
            Session(subject, identityProvider), new AuthorizationContext(clientId, [Scopes.OpenId], null), client);
        return token.EncodedJwt;
    }

    private static AuthSession Session(string subject, string identityProvider)
        => new(subject, Guid.NewGuid().ToString("N"), TimeProvider.System.GetUtcNow(), identityProvider);

    /// <summary>
    /// A host with a client that may use every grant and whose identifier equals the end user's subject, and a broker
    /// that may exchange other clients' tokens.
    /// </summary>
    private WebApplicationFactory<Program> CreateHost()
    {
        var secret = new ClientSecret
        {
            Sha512Hash = SHA512.HashData(Encoding.UTF8.GetBytes(TestConstants.ConfidentialClientSecret)),
        };
        var client = new ClientInfo(ClientId)
        {
            ClientSecrets = [secret],
            TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretPost,
            AllowedGrantTypes =
            [
                GrantTypes.AuthorizationCode,
                GrantTypes.RefreshToken,
                GrantTypes.ClientCredentials,
                GrantTypes.TokenExchange,
                GrantTypes.DeviceAuthorization,
                GrantTypes.Ciba,
            ],
            RedirectUris = [new Uri(TestConstants.RedirectUri, UriKind.Absolute)],
            OfflineAccessAllowed = true,
            BackChannelTokenDeliveryMode = BackchannelTokenDeliveryModes.Poll,
        };
        var broker = new ClientInfo(BrokerClientId)
        {
            ClientSecrets = [secret],
            TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretPost,
            AllowedGrantTypes = [GrantTypes.TokenExchange],
            AllowCrossClientSubjectTokenExchange = true,
        };
        var pairwise = new ClientInfo(PairwiseClientId)
        {
            ClientSecrets = [secret],
            TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretPost,
            AllowedGrantTypes = [GrantTypes.TokenExchange],
            SubjectType = SubjectTypes.Pairwise,
            SectorIdentifier = "pairwise.example.com",
        };

        return Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
        {
            services.Replace(ServiceDescriptor
                .Scoped<IUserDeviceAuthenticationHandler, ReachableUserDeviceHandler>());
            services.AddPairwiseSubjectIdentifiers(
                new PairwiseSubjectSettings { Salt = Convert.ToBase64String(new byte[32]) });
            services.PostConfigure<OidcOptions>(options =>
            {
                options.ServiceTokens.AccessToken.Encrypt = false;
                options.Clients = [.. options.Clients, client, broker, pairwise];
            });
        }));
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

    private sealed class ReachableUserDeviceHandler : IUserDeviceAuthenticationHandler
    {
        public Task<Result<AuthSession, OidcError>> InitiateAuthenticationAsync(
            ValidBackChannelAuthenticationRequest request)
            => Task.FromResult<Result<AuthSession, OidcError>>(Session(EndUser, EndUserIdentityProvider));
    }
}
