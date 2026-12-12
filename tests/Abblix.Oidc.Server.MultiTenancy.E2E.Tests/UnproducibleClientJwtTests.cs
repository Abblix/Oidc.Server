// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Diagnostics.CodeAnalysis;
using System.Buffers.Text;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Model;
using Microsoft.Extensions.DependencyInjection;

namespace Abblix.Oidc.Server.MultiTenancy.E2E.Tests;

/// <summary>
/// A JWT the server cannot sign for the client - here because no signing key of the tenant, which holds only an RSA key,
/// produces the ES256 the client registered - is not issued, and the endpoint answers it in its own protocol rather than
/// with a server error: the token endpoint with unauthorized_client (RFC 6749 section 5.2), the UserInfo endpoint with
/// invalid_token (RFC 6750 section 3.1, as OpenID Connect Core 1.0 section 5.3.3 has it answer).
/// </summary>
public sealed class UnproducibleClientJwtTests
{
    private const string Acme = SignedInTenantsHost.Acme;
    private const string ClientSecret = "client-secret";
    private const string TokenPath = "/connect/token";
    private const string UserInfoPath = "/connect/userinfo";
    [SuppressMessage("Minor Code Smell", "S1075",
        Justification = "Canonical test redirect_uri the client registers; not a deployment URL.")]
    private const string RedirectUri = "https://client.example.com/callback";

    private static Task<SignedInTenantsHost> StartAsync(
        Action<ClientInfo> configure, Func<string, JsonWebKey[]>? signingKeysOf = null,
        Action<IServiceCollection>? services = null)
        => SignedInTenantsHost.StartAsync(_ =>
        {
            var client = new ClientInfo(SignedInTenantsHost.ClientId)
            {
                ClientSecrets =
                [
                    new ClientSecret { Sha512Hash = SHA512.HashData(Encoding.UTF8.GetBytes(ClientSecret)) },
                ],
                TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretPost,
                AllowedGrantTypes = [GrantTypes.AuthorizationCode],
                RedirectUris = [new Uri(RedirectUri)],
                PkceRequired = true,
            };
            configure(client);
            return client;
        }, services, signingKeysOf);

    private static Task<HttpResponseMessage> RedeemAsync(SignedInTenantsHost host, string code)
        => host.Http.PostAsync(
            Acme + TokenPath,
            new FormUrlEncodedContent(new Dictionary<string, string>
            {
                [TokenRequest.Parameters.GrantType] = GrantTypes.AuthorizationCode,
                [TokenRequest.Parameters.Code] = code,
                [TokenRequest.Parameters.RedirectUri] = RedirectUri,
                [TokenRequest.Parameters.CodeVerifier] = SignedInTenantsHost.CodeVerifier,
                [ClientRequest.Parameters.ClientId] = SignedInTenantsHost.ClientId,
                [ClientRequest.Parameters.ClientSecret] = ClientSecret,
            }),
            TestContext.Current.CancellationToken);

    private static async Task<JsonNode> ReadJsonAsync(HttpResponseMessage response)
        => JsonNode.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))!;

    [Fact]
    public async Task MlDsaRefreshTokenIsRedeemableOnlyAtItsIssuer()
    {
        Assert.SkipUnless(MLDsa.IsSupported, "The operating system does not provide ML-DSA.");
        await using var host = await StartAsync(
            client =>
            {
                client.AllowedGrantTypes = [GrantTypes.AuthorizationCode, GrantTypes.RefreshToken];
                client.OfflineAccess = OfflineAccess.Allowed;
            },
            _ => [JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature), JsonWebKeyFactory.CreateMlDsa(SigningAlgorithms.MLDsa87)],
            services => services.Configure<OidcOptions>(
                options => options.ServiceTokens.RefreshToken.Signing.Algorithm = SigningAlgorithms.MLDsa87));

        var code = await host.CodeAtAsync(Acme, RedirectUri, $"{Scopes.OpenId} {Scopes.OfflineAccess}");
        using var tokens = await RedeemAsync(host, code);
        tokens.EnsureSuccessStatusCode();
        var refresh = (await ReadJsonAsync(tokens))[TokenResponse.Parameters.RefreshToken]!.GetValue<string>();
        var header = JsonNode.Parse(Base64Url.DecodeFromChars(refresh.Split('.')[0]))!;
        Assert.Equal(SigningAlgorithms.MLDsa87, header[JwtClaimTypes.Algorithm]!.GetValue<string>());
        using var wrong = await RefreshAsync(SignedInTenantsHost.Globex);
        Assert.Equal(ErrorCodes.InvalidGrant, (await ReadJsonAsync(wrong))[ErrorResponse.Parameters.Error]!.GetValue<string>());
        using var own = await RefreshAsync(Acme);
        own.EnsureSuccessStatusCode();
        Assert.NotNull((await ReadJsonAsync(own))[TokenResponse.Parameters.AccessToken]);

        Task<HttpResponseMessage> RefreshAsync(string tenant) => host.Http.PostAsync(tenant + TokenPath,
            new FormUrlEncodedContent(new Dictionary<string, string>
            {
                [TokenRequest.Parameters.GrantType] = GrantTypes.RefreshToken,
                [TokenRequest.Parameters.RefreshToken] = refresh,
                [ClientRequest.Parameters.ClientId] = SignedInTenantsHost.ClientId,
                [ClientRequest.Parameters.ClientSecret] = ClientSecret,
            }), TestContext.Current.CancellationToken);
    }

    [Fact]
    public async Task DiscoveryAndIdTokenIssuanceUseOnlyTheTenantsMlDsaKey()
    {
        Assert.SkipUnless(MLDsa.IsSupported, "The operating system does not provide ML-DSA.");
        var acmeKey = JsonWebKeyFactory.CreateMlDsa(SigningAlgorithms.MLDsa65);
        var globexKey = JsonWebKeyFactory.CreateMlDsa(SigningAlgorithms.MLDsa44);
        var mismatched = JsonWebKeyFactory.CreateMlDsa(SigningAlgorithms.MLDsa87) with
        {
            PublicKey = JsonWebKeyFactory.CreateMlDsa(SigningAlgorithms.MLDsa87).PublicKey,
        };
        await using var host = await StartAsync(
            client =>
            {
                client.IdentityTokenSignedResponseAlgorithm = SigningAlgorithms.MLDsa65;
                client.PostLogoutRedirectUris = [new Uri(RedirectUri)];
                client.BackChannelLogout = new BackChannelLogoutOptions(new Uri("https://client.example.com/back-channel-logout"));
            },
            tenant => tenant == "acme"
                ? [JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature), acmeKey]
                : [JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature), globexKey, mismatched]);

        await AssertDiscoveryAsync(Acme, SigningAlgorithms.MLDsa65);
        await AssertDiscoveryAsync(SignedInTenantsHost.Globex, SigningAlgorithms.MLDsa44);
        using var tokens = await RedeemAsync(host, await host.CodeAtAsync(Acme, RedirectUri));
        tokens.EnsureSuccessStatusCode();
        var idToken = (await ReadJsonAsync(tokens))[TokenResponse.Parameters.IdToken]!.GetValue<string>();
        var token = idToken.Split('.');
        var header = JsonNode.Parse(Base64Url.DecodeFromChars(token[0]))!;
        Assert.Equal(SigningAlgorithms.MLDsa65, header[JwtClaimTypes.Algorithm]!.GetValue<string>());
        using var verifier = MLDsa.ImportMLDsaPublicKey(MLDsaAlgorithm.MLDsa65, acmeKey.PublicKey!);
        Assert.True(verifier.VerifyData(Encoding.ASCII.GetBytes($"{token[0]}.{token[1]}"), Base64Url.DecodeFromChars(token[2])));

        using var wrongIssuer = await EndSessionAsync(SignedInTenantsHost.Globex);
        Assert.Equal(HttpStatusCode.BadRequest, wrongIssuer.StatusCode);
        using var issuingTenant = await EndSessionAsync(Acme);
        Assert.Equal(HttpStatusCode.Found, issuingTenant.StatusCode);

        Task<HttpResponseMessage> EndSessionAsync(string tenant) => host.Http.PostAsync(
            tenant + "/connect/endsession",
            new FormUrlEncodedContent(new Dictionary<string, string>
            {
                [EndSessionRequest.Parameters.IdTokenHint] = idToken,
                [EndSessionRequest.Parameters.PostLogoutRedirectUri] = RedirectUri,
            }),
            TestContext.Current.CancellationToken);

        async Task AssertDiscoveryAsync(string tenant, string expectedAlgorithm)
        {
            var discovery = JsonNode.Parse(await host.Http.GetStringAsync(
                tenant + "/.well-known/openid-configuration", TestContext.Current.CancellationToken))!;
            string[] fields =
            [
                ConfigurationResponse.Parameters.IdTokenSigningAlgValuesSupported,
                ConfigurationResponse.Parameters.UserInfoSigningAlgValuesSupported,
                ConfigurationResponse.Parameters.AuthorizationSigningAlgValuesSupported,
                ConfigurationResponse.Parameters.IntrospectionSigningAlgValuesSupported,
            ];
            foreach (var field in fields)
            {
                var algorithms = discovery[field]!.AsArray().Select(value => value!.GetValue<string>()).ToArray();
                Assert.Contains(SigningAlgorithms.RS256, algorithms);
                Assert.Equal([expectedAlgorithm], algorithms.Where(alg => alg.StartsWith("ML-DSA-", StringComparison.Ordinal)));
            }
        }
    }

    /// <summary>
    /// An ID token no tenant key can sign is refused with unauthorized_client, and the code it was asked for is left
    /// unspent: it is claimed only once the tokens are issued, so a second redemption is refused the same way rather
    /// than as a reuse.
    /// </summary>
    [Fact]
    public async Task AnIdTokenNoTenantKeySigns_IsRefusedWithUnauthorizedClient()
    {
        await using var host = await StartAsync(client =>
            client.IdentityTokenSignedResponseAlgorithm = SigningAlgorithms.ES256);
        var code = await host.CodeAtAsync(Acme, RedirectUri);

        var refused = await RedeemAsync(host, code);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(
            ErrorCodes.UnauthorizedClient,
            (await ReadJsonAsync(refused))[ErrorResponse.Parameters.Error]?.GetValue<string>());

        var again = await RedeemAsync(host, code);
        Assert.Equal(
            ErrorCodes.UnauthorizedClient,
            (await ReadJsonAsync(again))[ErrorResponse.Parameters.Error]?.GetValue<string>());
    }

    /// <summary>
    /// A UserInfo response the client registered signed with an algorithm no tenant key produces is refused with
    /// invalid_token, rather than sent unsigned or answered with a server error.
    /// </summary>
    [Fact]
    public async Task AUserInfoResponseNoTenantKeySigns_IsRefusedWithInvalidToken()
    {
        await using var host = await StartAsync(client =>
            client.UserInfoSignedResponseAlgorithm = SigningAlgorithms.ES256);
        var tokens = await ReadJsonAsync(await RedeemAsync(host, await host.CodeAtAsync(Acme, RedirectUri)));
        var accessToken = tokens[TokenResponse.Parameters.AccessToken]!.GetValue<string>();

        using var request = new HttpRequestMessage(HttpMethod.Get, Acme + UserInfoPath);
        request.Headers.Authorization = new AuthenticationHeaderValue(TokenTypes.Bearer, accessToken);
        var response = await host.Http.SendAsync(request, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Contains(
            ErrorCodes.InvalidToken,
            response.Headers.WwwAuthenticate.ToString(),
            StringComparison.Ordinal);
    }
}
