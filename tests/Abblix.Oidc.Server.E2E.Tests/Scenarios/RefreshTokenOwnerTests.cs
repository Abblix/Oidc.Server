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
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Tokens.Validation;
using Abblix.Oidc.Server.Model;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Xunit;
using HttpRequestHeaders = Abblix.Oidc.Server.Common.Constants.HttpRequestHeaders;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

/// <summary>
/// RFC 9700 section 4.14.2 ends the grant of a refresh token its client presents twice. Whoever else presents the
/// superseded token, and wherever, the grant stays with its client.
/// </summary>
public class RefreshTokenOwnerTests(TestFactory factory) : TestBase(factory)
{
    private const string OwnerId = "e2e-owner";
    private const string OtherId = "e2e-other";

    private static readonly RsaJsonWebKey OtherKey = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature);

    private static readonly RsaJsonWebKey PublicOtherKey = new()
    {
        Algorithm = OtherKey.Algorithm,
        Usage = OtherKey.Usage,
        KeyId = OtherKey.KeyId,
        Exponent = OtherKey.Exponent,
        Modulus = OtherKey.Modulus,
    };

    /// <summary>
    /// The places that read a token this server issued.
    /// </summary>
    public enum Reader
    {
        RefreshGrant,
        Revocation,
        Introspection,
        UserInfo,
        SubjectToken,
        SubjectTokenAsJwt,
        ActorToken,
        IdTokenHint,
        ClientConfiguration,
        ClientRegistration,
    }

    [Theory]
    [InlineData(Reader.RefreshGrant)]
    [InlineData(Reader.Revocation)]
    [InlineData(Reader.Introspection)]
    [InlineData(Reader.UserInfo)]
    [InlineData(Reader.SubjectToken)]
    [InlineData(Reader.SubjectTokenAsJwt)]
    [InlineData(Reader.ActorToken)]
    [InlineData(Reader.IdTokenHint)]
    [InlineData(Reader.ClientConfiguration)]
    [InlineData(Reader.ClientRegistration)]
    public async Task SupersededRefreshToken_LeavesTheGrantToItsClient(Reader reader)
    {
        await using var host = CreateHost();
        var (client, discovery) = await EndpointsAsync(host);
        var superseded = RefreshTokenOf(await CodeFlowTokensAsync(client, discovery, OwnerId));
        var active = await RefreshAsync(client, discovery, OwnerId, superseded);

        await PresentAsync(client, discovery, reader, superseded);

        await RefreshAsync(client, discovery, OwnerId, active);
    }

    /// <summary>
    /// The client of a superseded token ends the grant wherever it may present that token.
    /// </summary>
    [Theory]
    [InlineData(Reader.RefreshGrant)]
    [InlineData(Reader.Revocation)]
    [InlineData(Reader.Introspection)]
    [InlineData(Reader.SubjectToken)]
    public async Task SupersededRefreshToken_PresentedByItsClient_EndsTheGrant(Reader reader)
    {
        await using var host = CreateHost();
        var (client, discovery) = await EndpointsAsync(host);
        var superseded = RefreshTokenOf(await CodeFlowTokensAsync(client, discovery, OwnerId));
        var active = await RefreshAsync(client, discovery, OwnerId, superseded);

        await PresentAsync(client, discovery, reader, superseded, OwnerId);

        await AssertRefusedAsync(ErrorCodes.InvalidGrant, await PostAsync(client, discovery.TokenEndpoint, new()
        {
            [ClientRequest.Parameters.ClientId] = OwnerId,
            [TokenRequest.Parameters.GrantType] = GrantTypes.RefreshToken,
            [TokenRequest.Parameters.RefreshToken] = active,
        }));
    }

    /// <summary>
    /// The JWTs a client signs itself and this server validates.
    /// </summary>
    public enum ClientSigned
    {
        ClientAssertion,
        DPoPProof,
    }

    /// <summary>
    /// The identifiers of a grant and its tokens mean something only in a token this server issued.
    /// </summary>
    [Theory]
    [InlineData(ClientSigned.ClientAssertion)]
    [InlineData(ClientSigned.DPoPProof)]
    public async Task ClientSignedJwt_LeavesTheGrantItNamesAsItIs(ClientSigned kind)
    {
        await using var host = CreateHost();
        var (client, discovery) = await EndpointsAsync(host);
        var superseded = RefreshTokenOf(await CodeFlowTokensAsync(client, discovery, OwnerId));
        var issued = (await host.Services.GetRequiredService<IAuthServiceJwtValidator>().ValidateAsync(superseded))
            .GetSuccess().Payload;
        var active = await RefreshAsync(client, discovery, OwnerId, superseded);

        using var request = new HttpRequestMessage(HttpMethod.Post, discovery.TokenEndpoint);
        var form = new Dictionary<string, string>
        {
            [ClientRequest.Parameters.ClientId] = OtherId,
            [TokenRequest.Parameters.GrantType] = GrantTypes.RefreshToken,
            [TokenRequest.Parameters.RefreshToken] = RefreshTokenOf(
                await CodeFlowTokensAsync(client, discovery, OtherId)),
        };
        var jwt = await SignAsync(host, discovery, kind, issued);
        switch (kind)
        {
            case ClientSigned.ClientAssertion:
                form[ClientRequest.Parameters.ClientAssertionType] = ClientAssertionTypes.JwtBearer;
                form[ClientRequest.Parameters.ClientAssertion] = jwt;
                break;

            case ClientSigned.DPoPProof:
                form[ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret;
                request.Headers.Add(HttpRequestHeaders.DPoP, jwt);
                break;

            default:
                throw new ArgumentOutOfRangeException(nameof(kind), kind, null);
        }

        request.Content = new FormUrlEncodedContent(form);
        using (var response = await client.SendAsync(request, TestContext.Current.CancellationToken))
        {
            Assert.False(response.IsSuccessStatusCode);
        }

        await RefreshAsync(client, discovery, OwnerId, active);
    }

    /// <summary>
    /// A JWT signed by the other client and carrying the identifiers of <paramref name="issued"/>.
    /// </summary>
    private static Task<string> SignAsync(
        WebApplicationFactory<Program> host,
        DiscoveryDocument discovery,
        ClientSigned kind,
        JsonWebTokenPayload issued)
    {
        var now = host.Services.GetRequiredService<TimeProvider>().GetUtcNow();
        var token = new JsonWebToken
        {
            Header = { Algorithm = SigningAlgorithms.RS256 },
            Payload =
            {
                JwtId = issued.JwtId,
                GrantId = issued.GrantId,
                IssuedAt = now,
                ExpiresAt = now.AddMinutes(1),
            },
        };

        switch (kind)
        {
            case ClientSigned.ClientAssertion:
                token.Header.KeyId = OtherKey.KeyId;
                token.Payload.Issuer = OtherId;
                token.Payload.Subject = OtherId;
                token.Payload.Audiences = [discovery.Issuer.OriginalString];
                break;

            case ClientSigned.DPoPProof:
                token.Header.Type = JsonWebTokenTypes.DPoPProof;
                token.Header.VerificationKey = PublicOtherKey;
                token.Payload.Issuer = issued.Issuer;
                token.Payload.DPoPHttpMethod = HttpMethod.Post.Method;
                token.Payload.DPoPHttpUri = discovery.TokenEndpoint.OriginalString;
                break;

            default:
                throw new ArgumentOutOfRangeException(nameof(kind), kind, null);
        }

        return host.Services.GetRequiredService<IJsonWebTokenCreator>().IssueAsync(token, OtherKey);
    }

    /// <summary>
    /// Presents <paramref name="token"/> as <paramref name="presenter"/> where the client is named, and sees it
    /// refused.
    /// </summary>
    private static async Task PresentAsync(
        HttpClient client, DiscoveryDocument discovery, Reader reader, string token, string presenter = OtherId)
    {
        switch (reader)
        {
            case Reader.RefreshGrant:
                await AssertRefusedAsync(ErrorCodes.InvalidGrant, await PostAsync(client, discovery.TokenEndpoint, new()
                {
                    [ClientRequest.Parameters.ClientId] = presenter,
                    [TokenRequest.Parameters.GrantType] = GrantTypes.RefreshToken,
                    [TokenRequest.Parameters.RefreshToken] = token,
                }));
                break;

            case Reader.Revocation:
                using (var response = await PostAsync(client, discovery.RevocationEndpoint!, new()
                {
                    [ClientRequest.Parameters.ClientId] = presenter,
                    [RevocationRequest.Parameters.Token] = token,
                }))
                {
                    Assert.Equal(HttpStatusCode.OK, response.StatusCode);
                }
                break;

            case Reader.Introspection:
                using (var response = await PostAsync(client, discovery.IntrospectionEndpoint!, new()
                {
                    [ClientRequest.Parameters.ClientId] = presenter,
                    [IntrospectionRequest.Parameters.Token] = token,
                }))
                {
                    Assert.False((await ReadAsync(response))["active"]!.GetValue<bool>());
                }
                break;

            case Reader.UserInfo:
                Assert.Equal(
                    HttpStatusCode.Unauthorized,
                    await SendBearerAsync(client, HttpMethod.Get, discovery.UserInfoEndpoint!, token));
                break;

            case Reader.SubjectToken:
                await AssertNotExchangedAsync(client, discovery, token, TokenExchangeTokenTypes.RefreshToken, presenter);
                break;

            case Reader.SubjectTokenAsJwt:
                await AssertNotExchangedAsync(client, discovery, token, TokenExchangeTokenTypes.Jwt, presenter);
                break;

            case Reader.ActorToken:
                var own = await CodeFlowTokensAsync(client, discovery, OtherId);
                await AssertRefusedAsync(ErrorCodes.InvalidRequest, await PostAsync(client, discovery.TokenEndpoint, new()
                {
                    [TokenRequest.Parameters.GrantType] = GrantTypes.TokenExchange,
                    [TokenRequest.Parameters.SubjectToken] = RefreshTokenOf(own),
                    [TokenRequest.Parameters.SubjectTokenType] = TokenExchangeTokenTypes.RefreshToken,
                    [TokenRequest.Parameters.ActorToken] = token,
                    [TokenRequest.Parameters.ActorTokenType] = TokenExchangeTokenTypes.RefreshToken,
                }));
                break;

            case Reader.IdTokenHint:
                using (var response = await client.GetAsync(
                           $"{discovery.EndSessionEndpoint}?{EndSessionRequest.Parameters.IdTokenHint}={token}",
                           TestContext.Current.CancellationToken))
                {
                    Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
                }
                break;

            case Reader.ClientConfiguration:
                Assert.Equal(
                    HttpStatusCode.Unauthorized,
                    await SendBearerAsync(
                        client, HttpMethod.Get, new Uri($"{discovery.RegistrationEndpoint}/{OwnerId}"), token));
                break;

            case Reader.ClientRegistration:
                Assert.Equal(
                    HttpStatusCode.Unauthorized,
                    await SendBearerAsync(client, HttpMethod.Post, discovery.RegistrationEndpoint!, token));
                break;

            default:
                throw new ArgumentOutOfRangeException(nameof(reader), reader, null);
        }
    }

    private static async Task AssertNotExchangedAsync(
        HttpClient client, DiscoveryDocument discovery, string token, string tokenType, string presenter)
        => await AssertRefusedAsync(ErrorCodes.InvalidRequest, await PostAsync(client, discovery.TokenEndpoint, new()
        {
            [ClientRequest.Parameters.ClientId] = presenter,
            [TokenRequest.Parameters.GrantType] = GrantTypes.TokenExchange,
            [TokenRequest.Parameters.SubjectToken] = token,
            [TokenRequest.Parameters.SubjectTokenType] = tokenType,
        }));

    private static async Task<HttpStatusCode> SendBearerAsync(
        HttpClient client, HttpMethod method, Uri endpoint, string token)
    {
        using var request = new HttpRequestMessage(method, endpoint);
        request.Headers.Authorization = new AuthenticationHeaderValue(TokenTypes.Bearer, token);
        if (method == HttpMethod.Post)
        {
            request.Content = new StringContent(
                $$"""{"redirect_uris":["{{TestConstants.RedirectUri}}"]}""", Encoding.UTF8, "application/json");
        }

        using var response = await client.SendAsync(request, TestContext.Current.CancellationToken);
        return response.StatusCode;
    }

    private static async Task<string> RefreshAsync(
        HttpClient client, DiscoveryDocument discovery, string clientId, string refreshToken)
    {
        using var response = await PostAsync(client, discovery.TokenEndpoint, new()
        {
            [ClientRequest.Parameters.ClientId] = clientId,
            [TokenRequest.Parameters.GrantType] = GrantTypes.RefreshToken,
            [TokenRequest.Parameters.RefreshToken] = refreshToken,
        });
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return RefreshTokenOf(await ReadAsync(response));
    }

    private static async Task<JsonObject> CodeFlowTokensAsync(
        HttpClient client, DiscoveryDocument discovery, string clientId)
    {
        var (verifier, challenge) = GeneratePkcePair();
        var code = await AuthorizeAndExtractCodeAsync(client, discovery, new()
        {
            [AuthorizationRequest.Parameters.ClientId] = clientId,
            [AuthorizationRequest.Parameters.ResponseType] = ResponseTypes.Code,
            [AuthorizationRequest.Parameters.RedirectUri] = TestConstants.RedirectUri,
            [AuthorizationRequest.Parameters.Scope] = $"{Scopes.OpenId} {Scopes.OfflineAccess}",
            [AuthorizationRequest.Parameters.CodeChallenge] = challenge,
            [AuthorizationRequest.Parameters.CodeChallengeMethod] = CodeChallengeMethods.S256,
        });
        using var response = await PostAsync(client, discovery.TokenEndpoint, new()
        {
            [ClientRequest.Parameters.ClientId] = clientId,
            [TokenRequest.Parameters.GrantType] = GrantTypes.AuthorizationCode,
            [TokenRequest.Parameters.Code] = code,
            [TokenRequest.Parameters.CodeVerifier] = verifier,
            [AuthorizationRequest.Parameters.RedirectUri] = TestConstants.RedirectUri,
        });
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return await ReadAsync(response);
    }

    private static Task<HttpResponseMessage> PostAsync(HttpClient client, Uri endpoint, Dictionary<string, string> form)
    {
        form.TryAdd(ClientRequest.Parameters.ClientId, OtherId);
        form[ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret;
        return FormPostHelpers.PostFormAsync(client, endpoint, form);
    }

    private static string RefreshTokenOf(JsonObject tokens)
        => tokens[TokenRequest.Parameters.RefreshToken]!.GetValue<string>();

    private static async Task<JsonObject> ReadAsync(HttpResponseMessage response)
        => JsonNode.Parse(
            await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))!.AsObject();

    private static async Task AssertRefusedAsync(string expectedError, HttpResponseMessage response)
    {
        using (response)
        {
            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
            Assert.Equal(expectedError, (await ReadAsync(response))["error"]!.GetValue<string>());
        }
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
            services.PostConfigure<OidcOptions>(options =>
            {
                options.RequireInitialAccessToken = true;
                options.Clients = [.. options.Clients, Client(OwnerId), Client(OtherId, PublicOtherKey)];
            })));

    private static ClientInfo Client(string clientId, params JsonWebKey[] keys) => new(clientId)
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
        Jwks = new JsonWebKeySet(keys),
    };
}
