// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Net;
using System.Net.Http.Headers;
using System.Net.Mime;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.Model;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Features;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Endpoints.Introspection.Interfaces;
using Abblix.Oidc.Server.Features.PairwiseIdentifiers;
using Abblix.Oidc.Server.Features.SecureHttpFetch;
using Abblix.Oidc.Server.Features.UserInfo;
using Abblix.Oidc.Server.Model;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Xunit;
using Abblix.Jwt;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

// The access token's pseudonym comes from the code under test, not from the claims provider that shapes the id_token.
public class PairwiseProtectedSubjectTests(TestFactory factory) : TestBase(factory)
{
    private const string PairwiseClientId = "e2e-pairwise";
    private const string OtherSectorClientId = "e2e-pairwise-other-sector";
    private const string OtherSector = "other-sector.example.com";
    private const string RealSubject = "e2e-subject";

    [Fact]
    public async Task PairwiseClient_AccessMatchesIdToken_HidesRealSubject_AndUserInfoRecoversUser()
    {
        await using var host = CreateHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        var tokens = await ObtainPairwiseTokensAsync(client, discovery, Scopes.OpenId);
        var accessToken = tokens[TokenResponse.Parameters.AccessToken]!.GetValue<string>();

        var accessSub = DecodeJwtPayload(accessToken)[IanaClaimTypes.Sub]!.GetValue<string>();
        var idSub = DecodeJwtPayload(tokens[TokenResponse.Parameters.IdToken]!.GetValue<string>())[IanaClaimTypes.Sub]!.GetValue<string>();

        // RFC 9068 Section 2.2: the access token's sub matches the id_token's, both the per-sector pseudonym;
        // the recomputed value pins that it is that pseudonym and not the real subject.
        Assert.Equal(idSub, accessSub);
        Assert.Equal(ExpectedPseudonym(), accessSub);
        Assert.NotEqual(RealSubject, accessSub);
        Assert.NotEqual(RealSubject, idSub);

        // The server recovers the real subject by opening the reversible pseudonym in sub to resolve the user at
        // UserInfo - the real subject never appears in the client-visible token.
        using var request = new HttpRequestMessage(HttpMethod.Get, discovery.UserInfoEndpoint);
        request.Headers.Authorization = new AuthenticationHeaderValue(TokenTypes.Bearer, accessToken);
        var response = await client.SendAsync(request, TestContext.Current.CancellationToken);

        Assert.True(
            response.IsSuccessStatusCode,
            $"/userinfo rejected the pairwise access token: {(int)response.StatusCode} " +
            await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task PairwiseClient_Refresh_RecoversRealSubject_AndReissuesPseudonym()
    {
        await using var host = CreateHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        var tokens = await ObtainPairwiseTokensAsync(
            client, discovery, Scopes.OpenId, Scopes.OfflineAccess);
        var refreshToken = tokens[TokenResponse.Parameters.RefreshToken]!.GetValue<string>();

        // Refreshing opens the refresh token's pairwise sub to recover the real subject and re-issue against it.
        var refreshed = await ExchangeAsPairwiseAsync(client, discovery, PairwiseClientId, new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.RefreshToken,
            [TokenRequest.Parameters.RefreshToken] = refreshToken,
        });

        var accessToken = refreshed[TokenResponse.Parameters.AccessToken]!.GetValue<string>();
        var accessPayload = DecodeJwtPayload(accessToken);
        var accessSub = accessPayload[IanaClaimTypes.Sub]!.GetValue<string>();

        // The re-issued access token still carries the same pairwise pseudonym (not the real subject): refresh
        // opened the pseudonym to recover the real subject correctly, then re-sealed it to the same value.
        Assert.Equal(ExpectedPseudonym(), accessSub);
        Assert.NotEqual(RealSubject, accessSub);

        using var request = new HttpRequestMessage(HttpMethod.Get, discovery.UserInfoEndpoint);
        request.Headers.Authorization = new AuthenticationHeaderValue(TokenTypes.Bearer, accessToken);
        var response = await client.SendAsync(request, TestContext.Current.CancellationToken);

        Assert.True(
            response.IsSuccessStatusCode,
            $"/userinfo rejected the refreshed pairwise access token: {(int)response.StatusCode} " +
            await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task PairwiseClient_TokenExchange_OpensSubjectToken_AndReissuesPseudonym()
    {
        await using var host = CreateHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        var tokens = await ObtainPairwiseTokensAsync(client, discovery, Scopes.OpenId);
        var subjectToken = tokens[TokenResponse.Parameters.AccessToken]!.GetValue<string>();

        // Presenting the pairwise access token as an RFC 8693 subject_token forces the resolver to look the
        // pairwise client up and open the pseudonym in its sub back to the real subject before building the grant.
        var exchanged = await ExchangeAsPairwiseAsync(client, discovery, PairwiseClientId, new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.TokenExchange,
            [TokenRequest.Parameters.SubjectToken] = subjectToken,
            [TokenRequest.Parameters.SubjectTokenType] = TokenExchangeTokenTypes.AccessToken,
        });

        var exchangedToken = exchanged[TokenResponse.Parameters.AccessToken]!.GetValue<string>();
        var exchangedSub = DecodeJwtPayload(exchangedToken)[IanaClaimTypes.Sub]!.GetValue<string>();

        // Unopened, the pseudonym would be taken for the real subject and sealed again into a different value,
        // so this equality proves the subject_token was opened.
        Assert.Equal(ExpectedPseudonym(), exchangedSub);
        Assert.NotEqual(RealSubject, exchangedSub);
    }

    // A re-exchange keeps the actor's pseudonym only if the server opened the actor before sealing it anew.
    [Fact]
    public async Task PairwiseClient_Delegation_SealsTheActorForItsSector_AndAReexchangeKeepsIt()
    {
        await using var host = CreateHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        var subjectToken = await PairwiseAccessTokenAsync(client, discovery);
        var actorToken = await PairwiseAccessTokenAsync(client, discovery);
        var delegated = await ExchangeAsync(client, discovery, PairwiseClientId, subjectToken, actorToken);

        Assert.Equal(ExpectedPseudonym(), ActorSubjectOf(delegated));

        var reexchanged = await ExchangeAsync(client, discovery, PairwiseClientId, delegated, actorToken: null);

        Assert.Equal(ExpectedPseudonym(), ActorSubjectOf(reexchanged));
    }

    // The actor is opened under the first client's sector and sealed under the receiving client's.
    [Fact]
    public async Task ACrossClientExchange_ReSealsTheActorForTheReceivingClientsSector()
    {
        await using var host = CreateHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        var subjectToken = await PairwiseAccessTokenAsync(client, discovery);
        var actorToken = await PairwiseAccessTokenAsync(client, discovery);
        var delegated = await ExchangeAsync(client, discovery, PairwiseClientId, subjectToken, actorToken);

        var exchanged = await ExchangeAsync(client, discovery, OtherSectorClientId, delegated, actorToken: null);

        Assert.Equal(ExpectedPseudonym(OtherSectorClient()), ActorSubjectOf(exchanged));
        Assert.NotEqual(ExpectedPseudonym(), ActorSubjectOf(exchanged));
    }

    [Fact]
    public async Task APublicClientsActor_IsSealedForThePairwiseRecipient()
    {
        await using var host = CreateHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        var subjectToken = await PairwiseAccessTokenAsync(client, discovery);
        var actorToken = (await ObtainConfidentialOfflineTokensAsync(client, discovery))
            [TokenResponse.Parameters.AccessToken]!.GetValue<string>();
        Assert.Equal(RealSubject, DecodeJwtPayload(actorToken)[IanaClaimTypes.Sub]!.GetValue<string>());

        var delegated = await ExchangeAsync(client, discovery, PairwiseClientId, subjectToken, actorToken);

        Assert.Equal(ExpectedPseudonym(), ActorSubjectOf(delegated));
    }

    // RFC 8693 section 4.1: act "has the same semantics and format" in an introspection response.
    [Fact]
    public async Task Introspection_ShowsTheActorToEveryCaller_UnderItsOwnPseudonym()
    {
        await using var host = CreateHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        var subjectToken = await PairwiseAccessTokenAsync(client, discovery);
        var actorToken = await PairwiseAccessTokenAsync(client, discovery);
        var delegated = await ExchangeAsync(client, discovery, PairwiseClientId, subjectToken, actorToken);

        var byOwner = await IntrospectBySignedCallerAsync(client, discovery, delegated, PairwiseClientId);
        var byOther = await IntrospectBySignedCallerAsync(client, discovery, delegated, OtherSectorClientId);

        Assert.Equal(ExpectedPseudonym(), byOwner[IanaClaimTypes.Act]?[IanaClaimTypes.Sub]?.GetValue<string>());
        Assert.Equal(
            ExpectedPseudonym(OtherSectorClient()),
            byOther[IanaClaimTypes.Act]?[IanaClaimTypes.Sub]?.GetValue<string>());
    }

    private static async Task<string> PairwiseAccessTokenAsync(HttpClient client, DiscoveryDocument discovery)
        => (await ObtainPairwiseTokensAsync(client, discovery, Scopes.OpenId))
            [TokenResponse.Parameters.AccessToken]!.GetValue<string>();

    private static async Task<string> ExchangeAsync(
        HttpClient client,
        DiscoveryDocument discovery,
        string clientId,
        string subjectToken,
        string? actorToken)
    {
        var form = new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.TokenExchange,
            [TokenRequest.Parameters.SubjectToken] = subjectToken,
            [TokenRequest.Parameters.SubjectTokenType] = TokenExchangeTokenTypes.AccessToken,
        };
        if (actorToken is not null)
        {
            form[TokenRequest.Parameters.ActorToken] = actorToken;
            form[TokenRequest.Parameters.ActorTokenType] = TokenExchangeTokenTypes.AccessToken;
        }

        var response = await ExchangeAsPairwiseAsync(client, discovery, clientId, form);
        return response[TokenResponse.Parameters.AccessToken]!.GetValue<string>();
    }

    private static string? ActorSubjectOf(string token)
        => DecodeJwtPayload(token)[IanaClaimTypes.Act]?[IanaClaimTypes.Sub]?.GetValue<string>();

    // The pairwise pseudonym the code under test must produce for this client and subject, recomputed with the same
    // salt and client so the E2E can pin the exact expected value deterministically.
    private static string ExpectedPseudonym()
        => ExpectedPseudonym(new ClientInfo(PairwiseClientId)
        {
            SubjectType = SubjectTypes.Pairwise,
            RedirectUris = [new Uri(TestConstants.RedirectUri, UriKind.Absolute)],
        });

    private static string ExpectedPseudonym(ClientInfo client)
        => new SubjectTypeConverter(new PairwiseSubjectSettings { Salt = Convert.ToBase64String(new byte[32]) })
            .Convert(RealSubject, client);

    // Both clients hold the grants that name an end user with no redirect, so each proves its sector by publishing
    // the key it authenticates with on a host of that sector
    private static readonly RsaJsonWebKey ClientKey =
        JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature, SigningAlgorithms.PS256);

    private static readonly Uri PairwiseKeysUri = new($"https://{new Uri(TestConstants.RedirectUri).Host}/keys");
    private static readonly Uri OtherSectorKeysUri = new($"https://{OtherSector}/keys");

    private static ClientInfo OtherSectorClient() => new(OtherSectorClientId)
    {
        TokenEndpointAuthMethod = ClientAuthenticationMethods.PrivateKeyJwt,
        TokenEndpointAuthSigningAlgorithm = SigningAlgorithms.PS256,
        JwksUri = OtherSectorKeysUri,
        AllowedGrantTypes = [GrantTypes.TokenExchange],
        SubjectType = SubjectTypes.Pairwise,
        SectorIdentifier = OtherSector,
        CrossClientSubjectTokenExchange = CrossClientSubjectTokenExchange.Any,
        AllowCrossClientIntrospection = true,
    };

    private static async Task<JsonObject> ExchangeAsPairwiseAsync(
        HttpClient client, DiscoveryDocument discovery, string clientId, Dictionary<string, string> form)
    {
        form[ClientRequest.Parameters.ClientAssertionType] = ClientAssertionTypes.JwtBearer;
        form[ClientRequest.Parameters.ClientAssertion] =
            await ClientSecretJwtAssertion.IssueWithKeyAsync(clientId, ClientKey, discovery.Issuer.OriginalString);
        return await ExchangeCodeForTokensAsync(client, discovery, form);
    }

    private static async Task<JsonObject> IntrospectBySignedCallerAsync(
        HttpClient client, DiscoveryDocument discovery, string token, string callerClientId)
    {
        Assert.NotNull(discovery.IntrospectionEndpoint);
        var response = await FormPostHelpers.PostFormAsync(client, discovery.IntrospectionEndpoint,
            new Dictionary<string, string>
            {
                [ClientRequest.Parameters.ClientAssertionType] = ClientAssertionTypes.JwtBearer,
                [ClientRequest.Parameters.ClientAssertion] = await ClientSecretJwtAssertion.IssueWithKeyAsync(
                    callerClientId, ClientKey, discovery.Issuer.OriginalString),
                [IntrospectionRequest.Parameters.Token] = token,
            });
        var raw = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.True(response.IsSuccessStatusCode, $"introspect failed: {(int)response.StatusCode} {raw}");
        return JsonNode.Parse(raw)!.AsObject();
    }

    // The keys the two clients publish
    private sealed class PublishedKeys : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken cancellationToken)
            => Task.FromResult(request.RequestUri == PairwiseKeysUri || request.RequestUri == OtherSectorKeysUri
                ? new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(
                        JsonSerializer.Serialize(new JsonWebKeySet([ClientKey.Sanitize(includePrivateKeys: false)])),
                        Encoding.UTF8,
                        MediaTypeNames.Application.Json),
                }
                : new HttpResponseMessage(HttpStatusCode.NotFound));
    }

    private static async Task<JsonObject> ObtainPairwiseTokensAsync(
        HttpClient client,
        DiscoveryDocument discovery,
        params string[] scope)
    {
        var (verifier, challenge) = GeneratePkcePair();

        var code = await AuthorizeAndExtractCodeAsync(client, discovery, new ()
        {
            [AuthorizationRequest.Parameters.ClientId] = PairwiseClientId,
            [AuthorizationRequest.Parameters.ResponseType] = ResponseTypes.Code,
            [AuthorizationRequest.Parameters.RedirectUri] = TestConstants.RedirectUri,
            [AuthorizationRequest.Parameters.Scope] = string.Join(" ", scope),
            [AuthorizationRequest.Parameters.State] = Guid.NewGuid().ToString("N"),
            [AuthorizationRequest.Parameters.Nonce] = Guid.NewGuid().ToString("N"),
            [AuthorizationRequest.Parameters.CodeChallenge] = challenge,
            [AuthorizationRequest.Parameters.CodeChallengeMethod] = CodeChallengeMethods.S256,
        });

        return await ExchangeAsPairwiseAsync(client, discovery, PairwiseClientId, new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.AuthorizationCode,
            [TokenRequest.Parameters.Code] = code,
            [TokenRequest.Parameters.RedirectUri] = TestConstants.RedirectUri,
            [TokenRequest.Parameters.CodeVerifier] = verifier,
        });
    }

    // RFC 7662 Section 5 lets the server "transmit user identifiers as opaque service-specific strings, potentially
    // returning different identifiers to each protected resource": a pairwise caller gets its own pseudonym.
    [Fact]
    public async Task PairwiseIntrospector_ReceivesItsOwnPseudonym_NotTheRealSubject()
    {
        await using var host = CreateHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);

        // A token belonging to somebody else. Its owner is a public client, so it carries the real subject -
        // which is exactly what must not come back out of introspection.
        var tokens = await ObtainConfidentialOfflineTokensAsync(client, discovery);
        var accessToken = tokens[TokenResponse.Parameters.AccessToken]!.GetValue<string>();
        Assert.Equal(RealSubject, DecodeJwtPayload(accessToken)[IanaClaimTypes.Sub]!.GetValue<string>());

        var body = await IntrospectBySignedCallerAsync(client, discovery, accessToken, PairwiseClientId);

        Assert.True(
            body[IntrospectionSuccess.Parameters.Active]!.GetValue<bool>(),
            $"the protected resource was told a live token does not exist: {body.ToJsonString()}");

        var reported = body[IanaClaimTypes.Sub]?.GetValue<string>();
        Assert.NotEqual(RealSubject, reported);
        Assert.Equal(ExpectedPseudonym(), reported);
    }

    private WebApplicationFactory<Program> CreateHost()
    {
        var pairwiseClient = new ClientInfo(PairwiseClientId)
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.PrivateKeyJwt,
            TokenEndpointAuthSigningAlgorithm = SigningAlgorithms.PS256,
            JwksUri = PairwiseKeysUri,
            AllowedGrantTypes = [GrantTypes.AuthorizationCode, GrantTypes.RefreshToken, GrantTypes.TokenExchange],
            PkceRequired = true,
            RedirectUris = [new Uri(TestConstants.RedirectUri, UriKind.Absolute)],
            OfflineAccess = OfflineAccess.Allowed,
            SubjectType = SubjectTypes.Pairwise,

            // Also a protected resource receiving tokens of other clients, whose users it sees under its own pseudonyms.
            AllowCrossClientIntrospection = true,

            // Accepts an actor_token issued to another client in the delegation scenarios.
            CrossClientSubjectTokenExchange = CrossClientSubjectTokenExchange.Any,
        };

        return Factory.WithWebHostBuilder(builder =>
            builder.ConfigureTestServices(services =>
            {
                // The default stub writes the raw subject to sub; this provider applies the pairwise conversion.
                services.Replace(
                    ServiceDescriptor.Singleton<IUserClaimsProvider, PairwiseStaticUserClaimsProvider>());

                services.AddSingleton<IPostConfigureOptions<OidcOptions>>(_ =>
                    new PostConfigureOptions<OidcOptions>(
                        Options.DefaultName,
                        options =>
                        {
                            // Keep tokens signed-only so the test can decode sub; the reversible pairwise seal is
                            // independent of service-token encryption (it is keyed by the pairwise salt).
                            options.ServiceTokens.AccessToken.Encrypt = false;
                            options.ServiceTokens.RefreshToken.Encrypt = false;
                        }));

                services.AddHttpClient(SecureFetchTransport.HttpClientName)
                    .ConfigurePrimaryHttpMessageHandler(() => new PublishedKeys());

                services.PostConfigure<TestTenantSettings>(tenant =>
                {
                    tenant.PairwiseSubject = new PairwiseSubjectSettings { Salt = Convert.ToBase64String(new byte[32]) };
                    tenant.Clients = [.. tenant.Clients, pairwiseClient, OtherSectorClient()];
                });
            }));
    }

    private static HttpClient CreateClientFor(WebApplicationFactory<Program> host)
        => host.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = TestServerAddress.BaseAddress,
        });
}
