// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using System.Text.Json.Nodes;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Microsoft.AspNetCore.Mvc.Testing;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.Common.Constants;
using Xunit;
using Abblix.Jwt;
using ResponseParameters = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse.Parameters;
using RegistrationMembers = Abblix.Oidc.Server.Model.ClientRegistrationRequest.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

/// <summary>
/// RFC 8693 Token Exchange end-to-end against the test OIDC provider. Each test obtains a real
/// access token via the auth-code path first, then exercises the token-exchange grant at the
/// /token endpoint and asserts on the wire shape of the issued JWT.
/// </summary>
public class TokenExchangeTests(TestFactory factory) : TestBase(factory)
{
    private const string TokenExchangeGrantType = "urn:ietf:params:oauth:grant-type:token-exchange";
    private const string AccessTokenType = "urn:ietf:params:oauth:token-type:access_token";
    private const string IdTokenType = "urn:ietf:params:oauth:token-type:id_token";

    private const string PaymentInitiationWireJson =
        """[{"type":"payment_initiation","actions":["initiate"],"instructedAmount":{"currency":"EUR","amount":"500.00"}}]""";

    [Fact]
    public async Task Impersonation_preserves_subject_and_forwards_authorization_details()
    {
        // 1. Mint an access token via the standard auth-code flow.
        var initial = await PerformParFlowAsync(
            TestConstants.ConfidentialClientId, TestConstants.ConfidentialClientSecret,
            TestConstants.RedirectUri, PaymentInitiationWireJson);
        var subjectToken = initial[UserInfoRequest.Parameters.AccessToken]!.GetValue<string>();
        var originalSubject = DecodeJwtPayload(subjectToken)["sub"]!.GetValue<string>();

        // 2. Exchange it via grant_type=token-exchange.
        var exchanged = await PerformTokenExchangeAsync(new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = TokenExchangeGrantType,
            ["subject_token"] = subjectToken,
            ["subject_token_type"] = AccessTokenType,
            [AuthorizationRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
            [ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret,
        });

        // 3. Issued access token: same sub, AD forwarded byte-exact, no act claim.
        var newPayload = DecodeJwtPayload(exchanged[UserInfoRequest.Parameters.AccessToken]!.GetValue<string>());
        Assert.Equal(originalSubject, newPayload["sub"]!.GetValue<string>());
        var ad = newPayload[AuthorizationRequest.Parameters.AuthorizationDetails] as JsonArray;
        Assert.NotNull(ad);
        Assert.Equal(PaymentInitiationWireJson, ad!.ToJsonString());
        Assert.Null(newPayload["act"]);
    }

    [Fact]
    public async Task Delegation_emits_act_claim_with_actor_subject()
    {
        // 1. Mint the subject_token (the principal acting through the actor).
        var subject = await PerformParFlowAsync(
            TestConstants.ConfidentialClientId, TestConstants.ConfidentialClientSecret,
            TestConstants.RedirectUri, PaymentInitiationWireJson);
        var subjectToken = subject[UserInfoRequest.Parameters.AccessToken]!.GetValue<string>();
        var subjectSub = DecodeJwtPayload(subjectToken)["sub"]!.GetValue<string>();

        // 2. Mint the actor_token. Same client + flow stands in for a distinct service identity
        // -- the test exercises the act-chain wiring, not real cross-actor identity (TestHost has
        // a single auto-authenticated user).
        var actor = await PerformParFlowAsync(
            TestConstants.ConfidentialClientId, TestConstants.ConfidentialClientSecret,
            TestConstants.RedirectUri, PaymentInitiationWireJson);
        var actorToken = actor[UserInfoRequest.Parameters.AccessToken]!.GetValue<string>();
        var actorSub = DecodeJwtPayload(actorToken)["sub"]!.GetValue<string>();

        // 3. Exchange with both subject_token and actor_token.
        var exchanged = await PerformTokenExchangeAsync(new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = TokenExchangeGrantType,
            ["subject_token"] = subjectToken,
            ["subject_token_type"] = AccessTokenType,
            ["actor_token"] = actorToken,
            ["actor_token_type"] = AccessTokenType,
            [AuthorizationRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
            [ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret,
        });

        // 4. Issued token: sub = subject, act = { sub: actor }.
        var newPayload = DecodeJwtPayload(exchanged[UserInfoRequest.Parameters.AccessToken]!.GetValue<string>());
        Assert.Equal(subjectSub, newPayload["sub"]!.GetValue<string>());
        var act = newPayload["act"] as JsonObject;
        Assert.NotNull(act);
        Assert.Equal(actorSub, act!["sub"]!.GetValue<string>());
    }

    // Each exchange waits a second, so a fresh lifetime or authentication time would show in a JWT's whole seconds.
    [Theory]
    [InlineData(TokenExchangeTokenTypes.AccessToken, Scopes.OfflineAccess)]
    [InlineData(TokenExchangeTokenTypes.AccessToken, Scopes.Profile)]
    [InlineData(TokenExchangeTokenTypes.IdToken, Scopes.Profile)]
    [InlineData(TokenExchangeTokenTypes.RefreshToken, Scopes.OfflineAccess)]
    public async Task A_chain_of_exchanges_never_outlives_its_subject_token_and_keeps_its_sign_in(
        string subjectTokenType, string scope)
    {
        // The client uses the session at logout, so its ID token names the session and may be exchanged
        await using var host = Factory.WithSessionLogout();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        var tokens = await ObtainConfidentialOfflineTokensAsync(client, discovery, $"{Scopes.OpenId} {scope}");
        var signedInAt = DecodeJwtPayload(tokens[ResponseParameters.IdToken]!.GetValue<string>())[IanaClaimTypes.AuthTime]!
            .GetValue<long>();

        // An ID token states no identity provider, so a chain started from one names the server that issued it
        var accessPayload = DecodeJwtPayload(tokens[ResponseParameters.AccessToken]!.GetValue<string>());
        var signedInWith = accessPayload[
            subjectTokenType == TokenExchangeTokenTypes.IdToken ? IanaClaimTypes.Iss : JwtClaimTypes.IdentityProvider]!
            .GetValue<string>();

        var token = tokens[ResponseMemberOf(subjectTokenType)]!.GetValue<string>();
        var tokenType = subjectTokenType;
        for (var exchange = 1; exchange <= 2; exchange++)
        {
            var subjectExpiresAt = DecodeJwtPayload(token)[IanaClaimTypes.Exp]!.GetValue<long>();
            await Task.Delay(TimeSpan.FromSeconds(1.1), TestContext.Current.CancellationToken);

            var response = await ExchangeAsConfidentialClientAsync(client, discovery, token, tokenType);
            token = response[ResponseParameters.AccessToken]!.GetValue<string>();
            tokenType = TokenExchangeTokenTypes.AccessToken;

            var payload = DecodeJwtPayload(token);
            var expiresAt = payload[IanaClaimTypes.Exp]!.GetValue<long>();
            Assert.True(
                expiresAt <= subjectExpiresAt,
                $"exchange {exchange}: the token expires at {expiresAt}, after its subject token at {subjectExpiresAt}");
            Assert.Equal(
                expiresAt - payload[IanaClaimTypes.Iat]!.GetValue<long>(),
                response[ResponseParameters.ExpiresIn]!.GetValue<long>());
            Assert.Equal(signedInAt, payload[IanaClaimTypes.AuthTime]!.GetValue<long>());
            Assert.Equal(signedInWith, payload[JwtClaimTypes.IdentityProvider]!.GetValue<string>());
        }
    }

    [Fact]
    public async Task Dynamic_client_registration_round_trips_token_exchange_subject_token_types_metadata()
    {
        // Non-standard DCR metadata: token_exchange_subject_token_types lets a host pin the
        // per-client allowlist of RFC 8693 subject_token_type URIs at registration time. The
        // registered value flows ClientInfo -> response echo, and at runtime the grant handler
        // enforces it via TokenExchangeAllowedSubjectTokenTypes tri-state semantics.
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);

        var requested = new JsonObject
        {
            [RegistrationMembers.RedirectUris] = new JsonArray { TestConstants.RedirectUri },
            ["grant_types"] = new JsonArray { GrantTypes.AuthorizationCode },
            ["response_types"] = new JsonArray { "code" },
            ["token_endpoint_auth_method"] = "client_secret_post",
            ["token_exchange_subject_token_types"] = new JsonArray
            {
                "urn:ietf:params:oauth:token-type:access_token",
                "urn:ietf:params:oauth:token-type:id_token",
            },
        };
        var registered = await RegisterClientAsync(client, discovery, requested);

        var echoed = registered["token_exchange_subject_token_types"] as JsonArray;
        Assert.NotNull(echoed);
        Assert.Equal(2, echoed!.Count);
        Assert.Equal("urn:ietf:params:oauth:token-type:access_token", echoed[0]!.GetValue<string>());
        Assert.Equal("urn:ietf:params:oauth:token-type:id_token", echoed[1]!.GetValue<string>());
    }

    /// <summary>
    /// An actor_token is checked against a session revocation the same way a subject_token is, so an ID token naming
    /// no session is refused as the actor too, while the same exchange with an ID token that names its session goes
    /// through.
    /// </summary>
    [Theory]
    [InlineData(true, HttpStatusCode.OK)]
    [InlineData(false, HttpStatusCode.BadRequest)]
    public async Task An_actor_id_token_is_exchanged_only_when_it_names_its_session(
        bool clientUsesSessionAtLogout, HttpStatusCode expected)
    {
        await using var host = clientUsesSessionAtLogout
            ? Factory.WithSessionLogout()
            : Factory.WithWebHostBuilder(_ => { });
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        var subject = await PerformParFlowAsync(
            TestConstants.ConfidentialClientId, TestConstants.ConfidentialClientSecret,
            TestConstants.RedirectUri, PaymentInitiationWireJson, client: client);
        var actor = await PerformParFlowAsync(
            TestConstants.ConfidentialClientId, TestConstants.ConfidentialClientSecret,
            TestConstants.RedirectUri, PaymentInitiationWireJson, client: client);

        using var response = await FormPostHelpers.PostFormAsync(client, discovery.TokenEndpoint, new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = TokenExchangeGrantType,
            [TokenRequest.Parameters.SubjectToken] = subject[UserInfoRequest.Parameters.AccessToken]!.GetValue<string>(),
            [TokenRequest.Parameters.SubjectTokenType] = TokenExchangeTokenTypes.AccessToken,
            [TokenRequest.Parameters.ActorToken] = actor[ResponseParameters.IdToken]!.GetValue<string>(),
            [TokenRequest.Parameters.ActorTokenType] = TokenExchangeTokenTypes.IdToken,
            [ClientRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
            [ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret,
        });

        Assert.Equal(expected, response.StatusCode);
        if (expected == HttpStatusCode.BadRequest)
        {
            var body = JsonNode.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
            Assert.Equal(ErrorCodes.InvalidRequest, body?[ResponseParameters.Error]?.GetValue<string>());
        }
    }

    // RFC 8693 section 2.1 lists no redirect_uri, and RFC 6749 section 3.2 has an unrecognized one ignored.
    [Fact]
    public async Task A_redirect_uri_on_an_exchange_is_ignored()
    {
        var initial = await PerformParFlowAsync(
            TestConstants.ConfidentialClientId, TestConstants.ConfidentialClientSecret,
            TestConstants.RedirectUri, PaymentInitiationWireJson);
        var subjectToken = initial[ResponseParameters.AccessToken]!.GetValue<string>();

        var exchanged = await PerformTokenExchangeAsync(new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = TokenExchangeGrantType,
            [TokenRequest.Parameters.SubjectToken] = subjectToken,
            [TokenRequest.Parameters.SubjectTokenType] = TokenExchangeTokenTypes.AccessToken,
            [TokenRequest.Parameters.RedirectUri] = TestConstants.RedirectUri,
            [ClientRequest.Parameters.ClientId] = TestConstants.ConfidentialClientId,
            [ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret,
        });

        Assert.NotNull(exchanged[ResponseParameters.AccessToken]);
    }

    [Fact]
    public async Task Cross_client_id_token_exchange_rejected_by_default()
    {
        // Client A obtains an id_token whose audience names client A. A different client B presents
        // that id_token as subject_token. The confused-deputy guard must reject the exchange even
        // though the id_token is a valid, AS-signed token: an id_token carries no client_id claim,
        // so its origin is recovered from the audience. Without that recovery any client could
        // exchange any user's id_token for an access token bound to itself.
        // Client A uses the session at logout, so its id_token names the session and only the origin is at issue
        var clientA = TestConstants.ConfidentialClientId;
        await using var host = Factory.WithSessionLogout();
        var client = CreateClientFor(host);
        var issued = await PerformParFlowAsync(
            clientA, TestConstants.ConfidentialClientSecret,
            TestConstants.RedirectUri, PaymentInitiationWireJson, client: client);
        var idToken = issued[ResponseParameters.IdToken]!.GetValue<string>();

        // Premise of the finding: the id_token's aud is client A and it has no client_id claim.
        var idPayload = DecodeJwtPayload(idToken);
        Assert.Equal(clientA, idPayload["aud"]!.GetValue<string>());
        Assert.Null(idPayload[IanaClaimTypes.ClientId]);
        Assert.NotNull(idPayload[IanaClaimTypes.Sid]);

        var discovery = await FetchDiscoveryAsync(client);
        var response = await FormPostHelpers.PostFormAsync(client, discovery.TokenEndpoint, new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = TokenExchangeGrantType,
            ["subject_token"] = idToken,
            ["subject_token_type"] = IdTokenType,
            // Client B presents client A's id_token. Same shared secret across pre-seeded clients.
            [AuthorizationRequest.Parameters.ClientId] = TestConstants.UnrestrictedClientId,
            [ClientRequest.Parameters.ClientSecret] = TestConstants.ConfidentialClientSecret,
        });

        var raw = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.False(response.IsSuccessStatusCode,
            $"Expected cross-client exchange to be rejected, but got {(int)response.StatusCode}: {raw}");
        var error = JsonNode.Parse(raw)?.AsObject();
        Assert.Equal(ErrorCodes.InvalidRequest, error?[ResponseParameters.Error]?.GetValue<string>());
    }

    private static HttpClient CreateClientFor(WebApplicationFactory<Program> host)
        => host.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = TestServerAddress.BaseAddress,
        });

    private async Task<JsonObject> PerformTokenExchangeAsync(Dictionary<string, string> form)
    {
        var client = CreateClient();
        var discovery = await FetchDiscoveryAsync(client);
        return await ExchangeCodeForTokensAsync(client, discovery, form);
    }
}
