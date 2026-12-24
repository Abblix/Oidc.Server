// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using System.Net.Http.Headers;
using System.Text.Json.Nodes;
using Abblix.DependencyInjection;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.Model;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Endpoints.Token.Interfaces;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.Tokens;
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
/// End-to-end proof of the OAuth 2.0 Security BCP refresh-token rotation model (RFC 9700 Section 4.14.2)
/// against the real token endpoint and the real token registry: a replay of a superseded refresh token
/// revokes the entire token family, so the currently active token of the same authorization grant dies
/// with it. This is the reuse-detection behaviour that contains a stolen refresh token - a leaked token is
/// directly replayable for a public client, which is exactly why RFC 9700 Section 2.2.2 mandates rotation
/// there. The mechanism is client-type independent; the confidential client is used here as the most
/// heavily-exercised transport path.
/// </summary>
public class RefreshTokenFamilyRevocationTests(TestFactory factory) : TestBase(factory)
{
    [Fact]
    public async Task Replayed_superseded_refresh_token_revokes_the_whole_family()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        // A legitimate auth-code flow with offline_access issues the first refresh token of a new family
        // (rt1). The test client does not set AllowReuse, so it rotates by default (the secure default).
        var initial = await ObtainConfidentialOfflineTokensAsync(client, discovery);
        var rt1 = initial[TokenRequest.Parameters.RefreshToken]!.GetValue<string>();

        // A normal refresh rotates rt1 -> rt2: rt1 becomes superseded (marked Used) and rt2 is now the
        // legitimately active token of the family. This also proves rotation works end-to-end.
        var rt2 = await RotateAsync(client, discovery, rt1);
        Assert.NotEqual(rt1, rt2); // rotation actually minted a new token

        // THEFT: the stolen rt1 is replayed after it was rotated. The AS cannot tell an attacker from a
        // lagging client, so it rejects the reuse AND revokes the whole family (RFC 9700 Section 4.14.2).
        var replay = await RefreshAsync(client, discovery, rt1);
        await AssertInvalidGrantAsync(replay);

        // FAMILY CASCADE: rt2 was valid a moment ago, but the reuse of its sibling revoked the lineage, so
        // rt2 is now rejected too. The active token an attacker would be holding dies with the family.
        var afterCascade = await RefreshAsync(client, discovery, rt2);
        await AssertInvalidGrantAsync(afterCascade);
    }

    [Fact]
    public async Task Replaying_the_oldest_token_revokes_a_multi_generation_family()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        // Build a three-generation lineage rt1 -> rt2 -> rt3. Each rotation supersedes its predecessor and
        // carries the same grant_id forward, so rt1, rt2 and rt3 all belong to one family; rt3 is active.
        var initial = await ObtainConfidentialOfflineTokensAsync(client, discovery);
        var rt1 = initial[TokenRequest.Parameters.RefreshToken]!.GetValue<string>();
        var rt2 = await RotateAsync(client, discovery, rt1);
        var rt3 = await RotateAsync(client, discovery, rt2);
        Assert.NotEqual(rt1, rt2);
        Assert.NotEqual(rt2, rt3);
        Assert.NotEqual(rt1, rt3);

        // Replaying rt1 - superseded two generations ago - is still the breach signal that revokes the whole
        // family, not merely the token replayed (RFC 9700 Section 4.14.2).
        await AssertInvalidGrantAsync(await RefreshAsync(client, discovery, rt1));

        // Every member of the lineage is now dead: the already-superseded rt2 and, crucially, the still-active
        // rt3 - the token an attacker who had rotated forward would be holding.
        await AssertInvalidGrantAsync(await RefreshAsync(client, discovery, rt2));
        await AssertInvalidGrantAsync(await RefreshAsync(client, discovery, rt3));
    }

    [Fact]
    public Task Revoking_the_family_also_refuses_its_access_tokens()
        => RevokingTheFamilyRefusesItsAccessTokensAsync(CreateClient());

    /// <summary>
    /// A host's own service wrapping the library's through the members it knows issues tokens of the same family.
    /// </summary>
    [Fact]
    public async Task Revoking_the_family_also_refuses_the_access_tokens_of_a_hosts_own_service()
    {
        await using var host = Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(
            services => services.Decorate<IAccessTokenService, WrappingAccessTokenService>()));

        await RevokingTheFamilyRefusesItsAccessTokensAsync(host.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = TestServerAddress.BaseAddress,
        }));
    }

    /// <summary>
    /// A renewal refused for want of a key to encrypt the ID token to leaves the presented token usable, a host's own
    /// service spending it while it issues the next one included.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_renewal_whose_id_token_is_refused_is_served_when_repeated(bool hostsOwnService)
    {
        await using var host = Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
        {
            if (hostsOwnService)
                services.Decorate<IRefreshTokenService, WrappingRefreshTokenService>();
        }));
        var client = host.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = TestServerAddress.BaseAddress,
        });
        var discovery = await FetchDiscoveryAsync(client);
        var initial = await ObtainConfidentialOfflineTokensAsync(client, discovery);
        var refreshToken = initial[TokenRequest.Parameters.RefreshToken]!.GetValue<string>();
        var clientInfo = await host.Services.GetRequiredService<IClientInfoProvider>()
            .TryFindClientAsync(TestConstants.ConfidentialClientId);
        Assert.NotNull(clientInfo);

        clientInfo.IdentityTokenEncryptedResponseAlgorithm = EncryptionAlgorithms.KeyManagement.RsaOaep256;
        var refused = await RefreshAsync(client, discovery, refreshToken);
        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(
            ErrorCodes.UnauthorizedClient,
            (await ReadJsonAsync(refused))[ResponseParameters.Error]!.GetValue<string>());

        clientInfo.IdentityTokenEncryptedResponseAlgorithm = null;
        await RotateAsync(client, discovery, refreshToken);
    }

    private static async Task RevokingTheFamilyRefusesItsAccessTokensAsync(HttpClient client)
    {
        var discovery = await FetchDiscoveryAsync(client);

        // The first access token is issued together with rt1, the second one at the rotation that replaces it,
        // so between them they cover both ways the token endpoint issues an access token of this grant.
        var initial = await ObtainConfidentialOfflineTokensAsync(client, discovery);
        var rt1 = initial[TokenRequest.Parameters.RefreshToken]!.GetValue<string>();
        var rotated = await ReadJsonAsync(await RefreshAsync(client, discovery, rt1));
        string[] accessTokens =
        [
            initial[ResponseParameters.AccessToken]!.GetValue<string>(),
            rotated[ResponseParameters.AccessToken]!.GetValue<string>(),
        ];

        // An ID token goes to the client, which has no use for the family.
        Assert.All(
            [initial, rotated],
            response => Assert.DoesNotContain(
                JwtClaimTypes.GrantId, DecodeJwtPayload(response[ResponseParameters.IdToken]!.GetValue<string>())));

        foreach (var accessToken in accessTokens)
            Assert.Equal(HttpStatusCode.OK, await UserInfoStatusAsync(client, discovery, accessToken));

        await AssertInvalidGrantAsync(await RefreshAsync(client, discovery, rt1));

        foreach (var accessToken in accessTokens)
            Assert.Equal(HttpStatusCode.Unauthorized, await UserInfoStatusAsync(client, discovery, accessToken));
    }

    // RFC 7009 section 2.1: revoking a refresh token revokes its grant, its access tokens included.
    [Fact]
    public async Task Revoking_a_refresh_token_refuses_the_access_tokens_of_its_grant()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        var initial = await ObtainConfidentialOfflineTokensAsync(client, discovery);
        var refreshToken = initial[TokenRequest.Parameters.RefreshToken]!.GetValue<string>();
        var accessToken = initial[ResponseParameters.AccessToken]!.GetValue<string>();
        Assert.Equal(HttpStatusCode.OK, await UserInfoStatusAsync(client, discovery, accessToken));

        using var revoked = await FormPostHelpers.PostFormAsync(client, discovery.RevocationEndpoint!, new Dictionary<string, string>
        {
            [RevocationRequest.Parameters.Token] = refreshToken,
            [ClientRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
            [ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret,
        });

        Assert.Equal(HttpStatusCode.OK, revoked.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, await UserInfoStatusAsync(client, discovery, accessToken));
    }

    // An exchanged token is authority derived from the grant, so revoking the family must refuse it as well.
    [Fact]
    public async Task Revoking_the_family_also_refuses_a_token_exchanged_from_it()
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        var initial = await ObtainConfidentialOfflineTokensAsync(client, discovery);
        var subjectToken = initial[ResponseParameters.AccessToken]!.GetValue<string>();
        await ReadJsonAsync(await RefreshAsync(
            client, discovery, initial[TokenRequest.Parameters.RefreshToken]!.GetValue<string>()));
        var exchanged = await ExchangeAsConfidentialClientAsync(
            client, discovery, subjectToken, TokenExchangeTokenTypes.AccessToken);
        var delegated = exchanged[ResponseParameters.AccessToken]!.GetValue<string>();

        var family = DecodeJwtPayload(subjectToken)[JwtClaimTypes.GrantId]!.GetValue<string>();
        Assert.Equal(family, DecodeJwtPayload(delegated)[JwtClaimTypes.GrantId]!.GetValue<string>());
        Assert.Equal(HttpStatusCode.OK, await UserInfoStatusAsync(client, discovery, delegated));

        await AssertInvalidGrantAsync(await RefreshAsync(
            client, discovery, initial[TokenRequest.Parameters.RefreshToken]!.GetValue<string>()));

        Assert.Equal(HttpStatusCode.Unauthorized, await UserInfoStatusAsync(client, discovery, delegated));
    }

    private sealed class WrappingAccessTokenService(IAccessTokenService inner) : IAccessTokenService
    {
        public Task<EncodedJsonWebToken> CreateAccessTokenAsync(
            AuthSession authSession, AuthorizationContext authContext, ClientInfo clientInfo)
            => inner.CreateAccessTokenAsync(authSession, authContext, clientInfo);

        public Task<Result<AuthorizedGrant, OidcError>> AuthenticateByAccessTokenAsync(
            JsonWebToken accessToken, ClientInfo clientInfo)
            => inner.AuthenticateByAccessTokenAsync(accessToken, clientInfo);
    }

    private sealed class WrappingRefreshTokenService(IRefreshTokenService inner) : IRefreshTokenService
    {
        public Task<EncodedJsonWebToken?> CreateRefreshTokenAsync(
            AuthSession authSession, AuthorizationContext authContext, ClientInfo clientInfo, JsonWebToken? refreshToken)
            => inner.CreateRefreshTokenAsync(authSession, authContext, clientInfo, refreshToken);

        public Task<Result<AuthorizedGrant, OidcError>> AuthorizeByRefreshTokenAsync(
            JsonWebToken refreshToken, ClientInfo clientInfo)
            => inner.AuthorizeByRefreshTokenAsync(refreshToken, clientInfo);
    }

    private static async Task<HttpStatusCode> UserInfoStatusAsync(
        HttpClient client, DiscoveryDocument discovery, string accessToken)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, discovery.UserInfoEndpoint);
        request.Headers.Authorization = new AuthenticationHeaderValue(TokenTypes.Bearer, accessToken);
        using var response = await client.SendAsync(request, TestContext.Current.CancellationToken);
        return response.StatusCode;
    }

    private static async Task<HttpResponseMessage> RefreshAsync(
        HttpClient client, DiscoveryDocument discovery, string refreshToken) =>
        await FormPostHelpers.PostFormAsync(client, discovery.TokenEndpoint, new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.RefreshToken,
            [TokenRequest.Parameters.RefreshToken] = refreshToken,
            [ClientRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
            [ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret,
        });

    /// <summary>
    /// Refreshes with <paramref name="refreshToken"/>, asserts the rotation succeeded, and returns the newly
    /// issued refresh token - the next member of the same grant family.
    /// </summary>
    private static async Task<string> RotateAsync(HttpClient client, DiscoveryDocument discovery, string refreshToken)
    {
        var response = await RefreshAsync(client, discovery, refreshToken);
        var body = await ReadJsonAsync(response);
        Assert.True(response.IsSuccessStatusCode, $"refresh should rotate, got {(int)response.StatusCode}: {body}");
        return body[TokenRequest.Parameters.RefreshToken]!.GetValue<string>();
    }

    private static async Task<JsonObject> ReadJsonAsync(HttpResponseMessage response) =>
        JsonNode.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))!.AsObject();

    private static async Task AssertInvalidGrantAsync(HttpResponseMessage response)
    {
        var body = await ReadJsonAsync(response);
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(ErrorCodes.InvalidGrant, body[ResponseParameters.Error]!.GetValue<string>());
    }
}
