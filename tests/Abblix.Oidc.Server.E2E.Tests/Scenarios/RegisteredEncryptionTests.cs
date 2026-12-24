// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Buffers.Text;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Net.Mime;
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
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Model;
using Abblix.Utils;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Xunit;
using static Abblix.Jwt.EncryptionAlgorithms;
using ResponseParameters = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

/// <summary>
/// A response to a client is encrypted when the client registered a key management algorithm for it, under exactly that
/// algorithm, and refused where the client has no key for it.
/// </summary>
public class RegisteredEncryptionTests(TestFactory factory) : TestBase(factory)
{
    private const string ClientId = "e2e-encryption";
    private const string Secret = TestConstants.ConfidentialClientSecret;

    // The test host signs with an RSA key alone
    private const string UnavailableAlgorithm = SigningAlgorithms.ES256;

    private static readonly RsaJsonWebKey RsaKey = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Encryption) with
    {
        KeyId = "rsa",
        Usage = null,
        Algorithm = null,
    };

    private static readonly EllipticCurveJsonWebKey EcKey =
        JsonWebKeyFactory.CreateEllipticCurve(EllipticCurveTypes.P256, SigningAlgorithms.ES256) with
        {
            KeyId = "ec",
            Usage = null,
            Algorithm = null,
        };

    public static TheoryData<string> PublishedKeys => new(
        "ec", "rsa", "rsa for RS256", "rsa for encryption");

    /// <summary>
    /// OpenID Connect Dynamic Client Registration 1.0 section 2: "The default, if omitted, is that no encryption is
    /// performed", whatever keys the client publishes.
    /// </summary>
    [Theory]
    [MemberData(nameof(PublishedKeys))]
    public async Task ClientWithoutARegisteredAlgorithm_IsSentASignedToken(string published)
    {
        JsonWebKey key = published switch
        {
            "ec" => EcKey,
            "rsa" => RsaKey,
            "rsa for RS256" => RsaKey with { Algorithm = SigningAlgorithms.RS256 },
            _ => RsaKey with { Usage = PublicKeyUsages.Encryption },
        };
        await using var host = CreateHost(client => client.Jwks = Published(key));
        var (http, discovery) = await EndpointsAsync(host);

        var idToken = IdTokenOf(await ReadTokensAsync(await PasswordAsync(http, discovery)));

        Assert.Equal("user", DecodeJwtPayload(idToken)[IanaClaimTypes.Sub]!.GetValue<string>());
    }

    [Fact]
    public async Task RegisteredAlgorithm_IsTheOneUsed_WithTheKeyDeclaringIt()
    {
        await using var host = CreateHost(client =>
        {
            client.IdentityTokenEncryptedResponseAlgorithm = KeyManagement.RsaOaep;
            client.Jwks = Published(
                RsaKey with { KeyId = "other", Algorithm = KeyManagement.RsaOaep256 },
                RsaKey with { KeyId = "registered", Algorithm = KeyManagement.RsaOaep });
        });
        var (http, discovery) = await EndpointsAsync(host);

        var header = HeaderOf(IdTokenOf(await ReadTokensAsync(await PasswordAsync(http, discovery))));

        Assert.Equal(KeyManagement.RsaOaep, header[JwtClaimTypes.Algorithm]!.GetValue<string>());
        Assert.Equal("registered", header[JwtClaimTypes.KeyId]!.GetValue<string>());
    }

    [Fact]
    public async Task KeyOfTheWrongType_IsPassedOver()
    {
        await using var host = CreateHost(client =>
        {
            client.IdentityTokenEncryptedResponseAlgorithm = KeyManagement.EcdhEs;
            client.Jwks = Published(RsaKey, EcKey);
        });
        var (http, discovery) = await EndpointsAsync(host);

        var header = HeaderOf(IdTokenOf(await ReadTokensAsync(await PasswordAsync(http, discovery))));

        Assert.Equal(EcKey.KeyId, header[JwtClaimTypes.KeyId]!.GetValue<string>());
    }

    /// <summary>
    /// OpenID Connect Core 1.0 section 10.2: the key of a symmetric algorithm is derived from the client secret.
    /// </summary>
    [Fact]
    public async Task SymmetricAlgorithm_EncryptsWithTheKeyDerivedFromTheClientSecret()
    {
        await using var host = CreateHost(client =>
        {
            client.IdentityTokenEncryptedResponseAlgorithm = KeyManagement.Aes256KW;
            client.ClientSecrets = [client.ClientSecrets![0] with { Value = Secret }];
        });
        var (http, discovery) = await EndpointsAsync(host);

        var idToken = IdTokenOf(await ReadTokensAsync(await PasswordAsync(http, discovery)));

        var signed = await DecryptAsync(
            idToken, new OctetJsonWebKey { KeyValue = SHA256.HashData(Encoding.UTF8.GetBytes(Secret)) });
        Assert.Equal("user", DecodeJwtPayload(signed)[IanaClaimTypes.Sub]!.GetValue<string>());
    }

    [Fact]
    public async Task ClientWithNoKeyForItsAlgorithm_IsIssuedNoTokens()
    {
        await using var host = CreateHost(client =>
        {
            client.IdentityTokenEncryptedResponseAlgorithm = KeyManagement.RsaOaep;
            client.Jwks = Published(EcKey);
        });
        var (http, discovery) = await EndpointsAsync(host);

        await AssertRefusedAsync(ErrorCodes.UnauthorizedClient, await PasswordAsync(http, discovery));
    }

    [Fact]
    public async Task RefreshRefusedForLackOfAKey_LeavesTheRefreshTokenUsable()
    {
        await using var host = CreateHost(client =>
        {
            client.IdentityTokenEncryptedResponseAlgorithm = KeyManagement.RsaOaep;
            client.Jwks = Published(RsaKey);
        });
        var (http, discovery) = await EndpointsAsync(host);
        var tokens = await ReadTokensAsync(await PasswordAsync(http, discovery));
        var refreshToken = tokens[TokenRequest.Parameters.RefreshToken]!.GetValue<string>();

        await PublishAsync(host, null);
        await AssertRefusedAsync(ErrorCodes.UnauthorizedClient, await RefreshAsync(http, discovery, refreshToken));

        await PublishAsync(host, Published(RsaKey));
        await ReadTokensAsync(await RefreshAsync(http, discovery, refreshToken));
    }

    /// <summary>
    /// OpenID Connect Core 1.0 section 5.3.2: "The response MAY be encrypted without also being signed".
    /// </summary>
    [Fact]
    public async Task UserInfo_IsEncryptedWithoutBeingSigned()
    {
        await using var host = CreateHost(client =>
        {
            client.UserInfoEncryptedResponseAlgorithm = KeyManagement.RsaOaep;
            client.Jwks = Published(RsaKey);
        });
        var (http, discovery) = await EndpointsAsync(host);

        using var response = await UserInfoAsync(http, discovery);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(MediaTypes.Jwt, response.Content.Headers.ContentType?.MediaType);
        var claims = JsonNode.Parse(await DecryptAsync(await BodyAsync(response), RsaKey))!;
        Assert.Equal("user", claims[IanaClaimTypes.Sub]!.GetValue<string>());
        Assert.Equal(ClientId, claims[IanaClaimTypes.Aud]!.GetValue<string>());
    }

    [Fact]
    public async Task UserInfo_IsRefusedToAClientWithNoKeyForItsAlgorithm()
    {
        await using var host = CreateHost(
            client => client.UserInfoEncryptedResponseAlgorithm = KeyManagement.RsaOaep);
        var (http, discovery) = await EndpointsAsync(host);

        using var response = await UserInfoAsync(http, discovery);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Contains(
            response.Headers.WwwAuthenticate, challenge => challenge.Parameter!.Contains(ErrorCodes.InvalidToken));
    }

    [Fact]
    public async Task Introspection_IsRefusedToAClientWithNoKeyForItsAlgorithm()
    {
        await using var host = CreateHost(client =>
        {
            client.IntrospectionSignedResponseAlgorithm = SigningAlgorithms.RS256;
            client.IntrospectionEncryptedResponseAlgorithm = KeyManagement.RsaOaep;
        });
        var (http, discovery) = await EndpointsAsync(host);

        await AssertRefusedAsync(ErrorCodes.UnauthorizedClient, await IntrospectionJwtAsync(http, discovery));
    }

    /// <summary>
    /// RFC 9701 section 6 on <c>introspection_signed_response_alg</c>: "The default, if omitted, is RS256".
    /// </summary>
    [Fact]
    public async Task Introspection_IsSignedWithTheDefaultAndEncrypted_WhereOnlyEncryptionIsRegistered()
    {
        await using var host = CreateHost(client =>
        {
            client.IntrospectionEncryptedResponseAlgorithm = KeyManagement.RsaOaep;
            client.Jwks = Published(RsaKey);
        });
        var (http, discovery) = await EndpointsAsync(host);

        using var response = await IntrospectionJwtAsync(http, discovery);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(MediaTypes.TokenIntrospectionJwt, response.Content.Headers.ContentType?.MediaType);

        var signed = await DecryptAsync(await BodyAsync(response), RsaKey);
        var header = JsonNode.Parse(Base64Url.DecodeFromChars(signed.Split('.')[0]))!;
        Assert.Equal(SigningAlgorithms.RS256, header[JwtClaimTypes.Algorithm]!.GetValue<string>());

        var claims = DecodeJwtPayload(signed);
        Assert.Equal(ClientId, claims[IanaClaimTypes.Aud]!.GetValue<string>());
        Assert.True(claims[IanaClaimTypes.TokenIntrospection]!["active"]!.GetValue<bool>());
    }

    [Fact]
    public async Task Introspection_IsSignedWithTheDefault_WhereTheClientRegisteredNoAlgorithm()
    {
        await using var host = CreateHost(client => client.Jwks = Published(RsaKey));
        var (http, discovery) = await EndpointsAsync(host);

        using var response = await IntrospectionJwtAsync(http, discovery);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(MediaTypes.TokenIntrospectionJwt, response.Content.Headers.ContentType?.MediaType);
        var signed = await BodyAsync(response);
        var header = JsonNode.Parse(Base64Url.DecodeFromChars(signed.Split('.')[0]))!;
        Assert.Equal(SigningAlgorithms.RS256, header[JwtClaimTypes.Algorithm]!.GetValue<string>());
        Assert.True(DecodeJwtPayload(signed)[IanaClaimTypes.TokenIntrospection]!["active"]!.GetValue<bool>());
    }

    /// <summary>
    /// RFC 9110 section 15.5.7: a JWT no key of the server signs is a representation it cannot produce, so the caller
    /// gets the JSON document where it accepts one.
    /// </summary>
    [Theory]
    [InlineData(false, HttpStatusCode.NotAcceptable)]
    [InlineData(true, HttpStatusCode.OK)]
    public async Task Introspection_NoServerKeySigns_IsJsonOrNotAcceptable(bool jsonAccepted, HttpStatusCode expected)
    {
        await using var host = CreateHost(client => client.IntrospectionSignedResponseAlgorithm = UnavailableAlgorithm);
        var (http, discovery) = await EndpointsAsync(host);

        using var response = await IntrospectionJwtAsync(http, discovery, jsonAccepted);

        Assert.Equal(expected, response.StatusCode);
        var body = JsonNode.Parse(await BodyAsync(response))!;
        if (jsonAccepted)
            Assert.True(body["active"]!.GetValue<bool>());
        else
            Assert.NotNull(body[ResponseParameters.Error]);
    }

    [Fact]
    public async Task TokensAndUserInfoNoServerKeySigns_AreRefused()
    {
        await using var host = CreateHost(
            client => client.IdentityTokenSignedResponseAlgorithm = UnavailableAlgorithm);
        var (http, discovery) = await EndpointsAsync(host);
        await AssertRefusedAsync(ErrorCodes.UnauthorizedClient, await PasswordAsync(http, discovery));

        await using var userInfoHost = CreateHost(
            client => client.UserInfoSignedResponseAlgorithm = UnavailableAlgorithm);
        (http, discovery) = await EndpointsAsync(userInfoHost);
        using var response = await UserInfoAsync(http, discovery);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Contains(
            response.Headers.WwwAuthenticate, challenge => challenge.Parameter!.Contains(ErrorCodes.InvalidToken));
    }

    /// <summary>
    /// OpenID Connect Dynamic Client Registration 1.0 section 2: where <c>id_token_encrypted_response_enc</c> is
    /// omitted, "the default ... is A128CBC-HS256", whatever the server's own default.
    /// </summary>
    [Fact]
    public async Task ContentEncryptionTheClientDidNotRegister_IsTheSpecificationsDefault()
    {
        await using var host = CreateHost(client =>
        {
            client.IdentityTokenEncryptedResponseAlgorithm = KeyManagement.RsaOaep;
            client.Jwks = Published(RsaKey);
        });
        var (http, discovery) = await EndpointsAsync(host);

        var header = HeaderOf(IdTokenOf(await ReadTokensAsync(await PasswordAsync(http, discovery))));

        Assert.Equal(ContentEncryption.Aes128CbcHmacSha256, header["enc"]!.GetValue<string>());
    }

    /// <summary>
    /// A client that cannot be sent the response JWT is told so at its redirect URI, in the plain mode the requested
    /// one delivers through (RFC 6749 section 4.1.2.1).
    /// </summary>
    [Fact]
    public async Task AuthorizationResponseJwt_IsRefusedAtTheRedirectUri()
    {
        const string redirectUri = "https://client.example.com/callback";
        await using var host = CreateHost(client =>
        {
            client.AuthorizationEncryptedResponseAlgorithm = KeyManagement.RsaOaep;
            client.AllowedGrantTypes = [GrantTypes.AuthorizationCode];
            client.RedirectUris = [new Uri(redirectUri)];
        });
        var (http, discovery) = await EndpointsAsync(host);

        var error = await AuthorizeAndExtractErrorAsync(http, discovery, new()
        {
            [AuthorizationRequest.Parameters.ClientId] = ClientId,
            [AuthorizationRequest.Parameters.ResponseType] = ResponseTypes.Code,
            [AuthorizationRequest.Parameters.ResponseMode] = ResponseModes.QueryJwt,
            [AuthorizationRequest.Parameters.RedirectUri] = redirectUri,
            [AuthorizationRequest.Parameters.Scope] = Scopes.OpenId,
            [AuthorizationRequest.Parameters.State] = "state",
            [AuthorizationRequest.Parameters.CodeChallenge] = GeneratePkcePair().Challenge,
            [AuthorizationRequest.Parameters.CodeChallengeMethod] = CodeChallengeMethods.S256,
        });

        Assert.Equal(ErrorCodes.UnauthorizedClient, error);
    }

    /// <summary>
    /// OpenID Connect Core 1.0 section 10.2: a registration naming an algorithm the client will have no key for.
    /// </summary>
    [Theory]
    [InlineData(KeyManagement.RsaOaep, ClientAuthenticationMethods.ClientSecretBasic, null)]
    [InlineData(KeyManagement.Aes256KW, ClientAuthenticationMethods.ClientSecretBasic, null)]
    [InlineData(null, ClientAuthenticationMethods.ClientSecretBasic, ContentEncryption.Aes256CbcHmacSha512)]
    public async Task RegistrationTheClientCouldNotBeEncryptedToUnder_IsRefused(
        string? algorithm, string authenticationMethod, string? contentEncryption)
    {
        var http = CreateClient();
        var discovery = await FetchDiscoveryAsync(http);

        using var response = await http.PostAsJsonAsync(discovery.RegistrationEndpoint, new JsonObject
        {
            [ClientRegistrationRequest.Parameters.RedirectUris] = new JsonArray("https://client.example.com/callback"),
            [ClientRegistrationRequest.Parameters.TokenEndpointAuthMethod] = authenticationMethod,
            [ClientRegistrationRequest.Parameters.IdTokenEncryptedResponseAlg] = algorithm,
            [ClientRegistrationRequest.Parameters.IdTokenEncryptedResponseEnc] = contentEncryption,
        }, TestContext.Current.CancellationToken);

        await AssertRefusedAsync(ErrorCodes.InvalidClientMetadata, response);
    }

    /// <summary>
    /// The answer to the client asking for the introspection of its own token as a JWT.
    /// </summary>
    private static async Task<HttpResponseMessage> IntrospectionJwtAsync(
        HttpClient http, DiscoveryDocument discovery, bool jsonAccepted = false)
    {
        var tokens = await ReadTokensAsync(await PasswordAsync(http, discovery));

        using var request = new HttpRequestMessage(HttpMethod.Post, discovery.IntrospectionEndpoint);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue(MediaTypes.TokenIntrospectionJwt));
        if (jsonAccepted)
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue(MediaTypeNames.Application.Json));
        request.Content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            [ClientRequest.Parameters.ClientId] = ClientId,
            [ClientRequest.Parameters.ClientSecret] = Secret,
            [IntrospectionRequest.Parameters.Token] = tokens[ResponseParameters.AccessToken]!.GetValue<string>(),
        });

        return await http.SendAsync(request, TestContext.Current.CancellationToken);
    }

    private static JsonWebKeySet Published(params JsonWebKey[] keys)
        => new([.. keys.Select(key => key.Sanitize(includePrivateKeys: false))]);

    private static async Task PublishAsync(WebApplicationFactory<Program> host, JsonWebKeySet? keys)
    {
        await using var scope = host.Services.CreateAsyncScope();
        var client = await scope.ServiceProvider.GetRequiredService<IClientInfoProvider>().TryFindClientAsync(ClientId);
        client!.Jwks = keys;
    }

    private static Task<HttpResponseMessage> PasswordAsync(HttpClient http, DiscoveryDocument discovery)
        => PostTokenAsync(http, discovery, new()
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.Password,
            [TokenRequest.Parameters.Username] = "user",
            [TokenRequest.Parameters.Password] = "password",
            [TokenRequest.Parameters.Scope] = $"{Scopes.OpenId} {Scopes.OfflineAccess}",
        });

    private static Task<HttpResponseMessage> RefreshAsync(
        HttpClient http, DiscoveryDocument discovery, string refreshToken)
        => PostTokenAsync(http, discovery, new()
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.RefreshToken,
            [TokenRequest.Parameters.RefreshToken] = refreshToken,
        });

    private static Task<HttpResponseMessage> PostTokenAsync(
        HttpClient http, DiscoveryDocument discovery, Dictionary<string, string> form)
    {
        form[ClientRequest.Parameters.ClientId] = ClientId;
        form[ClientRequest.Parameters.ClientSecret] = Secret;
        return FormPostHelpers.PostFormAsync(http, discovery.TokenEndpoint, form);
    }

    private static async Task<HttpResponseMessage> UserInfoAsync(HttpClient http, DiscoveryDocument discovery)
    {
        var tokens = await ReadTokensAsync(await PasswordAsync(http, discovery));
        using var request = new HttpRequestMessage(HttpMethod.Get, discovery.UserInfoEndpoint);
        request.Headers.Authorization = new AuthenticationHeaderValue(
            TokenTypes.Bearer, tokens[ResponseParameters.AccessToken]!.GetValue<string>());
        return await http.SendAsync(request, TestContext.Current.CancellationToken);
    }

    private static async Task<JsonObject> ReadTokensAsync(HttpResponseMessage response)
    {
        var body = await BodyAsync(response);
        Assert.True(response.StatusCode == HttpStatusCode.OK, $"{(int)response.StatusCode} {body}");
        return JsonNode.Parse(body)!.AsObject();
    }

    private static async Task AssertRefusedAsync(string expectedError, HttpResponseMessage response)
    {
        var body = await BodyAsync(response);
        Assert.True(response.StatusCode == HttpStatusCode.BadRequest, $"{(int)response.StatusCode} {body}");
        Assert.Equal(expectedError, JsonNode.Parse(body)![ResponseParameters.Error]!.GetValue<string>());
    }

    private static Task<string> BodyAsync(HttpResponseMessage response)
        => response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);

    private static string IdTokenOf(JsonObject tokens) => tokens[ResponseParameters.IdToken]!.GetValue<string>();

    /// <summary>
    /// The header of an encrypted token, which has five parts.
    /// </summary>
    private static JsonObject HeaderOf(string jwe)
    {
        var parts = jwe.Split('.');
        Assert.Equal(5, parts.Length);
        return JsonNode.Parse(Base64Url.DecodeFromChars(parts[0]))!.AsObject();
    }

    private static async Task<string> DecryptAsync(string jwe, JsonWebKey key)
    {
        await using var services = new ServiceCollection()
            .AddSingleton(TimeProvider.System)
            .AddLogging()
            .AddJsonWebTokens()
            .BuildServiceProvider();

        var decrypted = await services.GetRequiredService<IJsonWebTokenEncryptor>()
            .DecryptAsync(jwe.Split('.'), new[] { key }.ToAsyncEnumerable(), TestContext.Current.CancellationToken);

        Assert.True(decrypted.TryGetSuccess(out var plaintext), jwe);
        return Encoding.UTF8.GetString(plaintext);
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

    private WebApplicationFactory<Program> CreateHost(Action<ClientInfo> register)
    {
        var client = new ClientInfo(ClientId)
        {
            ClientSecrets = [new ClientSecret { Sha512Hash = SHA512.HashData(Encoding.UTF8.GetBytes(Secret)) }],
            TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretPost,
            AllowedGrantTypes = [GrantTypes.Password, GrantTypes.RefreshToken],
            OfflineAccessAllowed = true,
        };
        register(client);

        return Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
        {
            services.AddSingleton<IUserCredentialsAuthenticator, AnyCredentialsAuthenticator>();
            services.Decompose<IAuthorizationGrantHandler>()
                .AddLast(ServiceDescriptor.Singleton<IAuthorizationGrantHandler, PasswordGrantHandler>());
            services.PostConfigure<OidcOptions>(options => options.Clients = [.. options.Clients, client]);
        }));
    }

    private sealed class AnyCredentialsAuthenticator(TimeProvider clock) : IUserCredentialsAuthenticator
    {
        public Task<Result<AuthorizedGrant, OidcError>> ValidateAsync(
            string userName, string password, AuthorizationContext context)
            => Task.FromResult<Result<AuthorizedGrant, OidcError>>(new AuthorizedGrant(
                new AuthSession(userName, Guid.NewGuid().ToString("N"), clock.GetUtcNow(), "local"), context));
    }
}
