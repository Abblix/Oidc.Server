// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Text.Json;
using System.Text.Json.Nodes;
using Abblix.Jwt;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Microsoft.Extensions.DependencyInjection;
using Abblix.Oidc.Server.Model;
using Abblix.Oidc.Server.Common.Constants;
using Xunit;
using RegistrationMembers = Abblix.Oidc.Server.Model.ClientRegistrationRequest.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

// RFC 9101 (JAR) with RFC 9396 (RAR): authorization_details signed into the request object
public partial class JarRichAuthorizationRequestsTests(TestFactory factory) : TestBase(factory)
{
    private const string PaymentInitiationWireJson =
        """[{"type":"payment_initiation","actions":["initiate"],"instructedAmount":{"currency":"EUR","amount":"500.00"}}]""";

    private static readonly IServiceProvider JwtServices = BuildJwtServices();

    private static IServiceProvider BuildJwtServices()
    {
        var services = new ServiceCollection();
        services.AddSingleton(TimeProvider.System);
        services.AddLogging();
        services.AddJsonWebTokens();
        return services.BuildServiceProvider();
    }

    [Fact]
    public async Task SignedRequestObject_carries_authorization_details_into_access_token()
    {
        var httpClient = CreateClient();
        var discovery = await FetchDiscoveryAsync(httpClient);
        var (verifier, challenge) = GeneratePkcePair();

        var clientKey = JsonWebKeyFactory.CreateRsa(PublicKeyUsages.Signature);

        var dcrBody = new JsonObject
        {
            [RegistrationMembers.RedirectUris] = new JsonArray { TestConstants.RedirectUri },
            [RegistrationMembers.GrantTypes] = new JsonArray { GrantTypes.AuthorizationCode },
            [RegistrationMembers.ResponseTypes] = new JsonArray { ResponseTypes.Code },
            [RegistrationMembers.TokenEndpointAuthMethod] = ClientAuthenticationMethods.ClientSecretPost,
            [RegistrationMembers.Jwks] = JsonSerializer.SerializeToNode(PublicJwksFor(clientKey)),
            [RegistrationMembers.AuthorizationDetailsTypes] = new JsonArray { TestConstants.PaymentInitiationType },
        };
        var registered = await RegisterClientAsync(httpClient, discovery, dcrBody);
        var clientId = registered[ClientRegistrationResponse.Parameters.ClientId]!.GetValue<string>();
        var clientSecret = registered[ClientRegistrationResponse.Parameters.ClientSecret]!.GetValue<string>();

        // aud is the issuer identifier byte-exact: AbsoluteUri appends a slash to a root URL.
        var now = TimeProvider.System.GetUtcNow();
        var requestJwt = new JsonWebToken
        {
            Header = { Algorithm = SigningAlgorithms.RS256, KeyId = clientKey.KeyId },
            Payload =
            {
                Issuer = clientId,
                Audiences = [discovery.Issuer.OriginalString],
                IssuedAt = now,
                ExpiresAt = now.AddMinutes(5),
            },
        };
        requestJwt.Payload.Json[AuthorizationRequest.Parameters.ResponseType] = ResponseTypes.Code;
        requestJwt.Payload.Json[AuthorizationRequest.Parameters.ClientId] = clientId;
        requestJwt.Payload.Json[AuthorizationRequest.Parameters.RedirectUri] = TestConstants.RedirectUri;
        requestJwt.Payload.Json[AuthorizationRequest.Parameters.Scope] = Scopes.OpenId;
        requestJwt.Payload.Json[AuthorizationRequest.Parameters.State] = Guid.NewGuid().ToString("N");
        requestJwt.Payload.Json[AuthorizationRequest.Parameters.Nonce] = Guid.NewGuid().ToString("N");
        requestJwt.Payload.Json[AuthorizationRequest.Parameters.CodeChallenge] = challenge;
        requestJwt.Payload.Json[AuthorizationRequest.Parameters.CodeChallengeMethod] = CodeChallengeMethods.S256;
        requestJwt.Payload.Json[AuthorizationRequest.Parameters.AuthorizationDetails] = JsonNode.Parse(PaymentInitiationWireJson);

        var creator = JwtServices.GetRequiredService<IJsonWebTokenCreator>();
        var signedRequest = await creator.IssueAsync(requestJwt, clientKey);

        // RFC 9101 section 5: parameters travel inside the JWT, client_id outside so its jwks is found first.
        var code = await AuthorizeAndExtractCodeAsync(httpClient, discovery, new Dictionary<string, string>
        {
            [AuthorizationRequest.Parameters.ClientId] = clientId,
            [AuthorizationRequest.Parameters.Request] = signedRequest,
        });

        var tokenResponse = await ExchangeCodeForTokensAsync(httpClient, discovery, new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.AuthorizationCode,
            [TokenRequest.Parameters.Code] = code,
            [TokenRequest.Parameters.RedirectUri] = TestConstants.RedirectUri,
            [TokenRequest.Parameters.CodeVerifier] = verifier,
            [ClientRequest.Parameters.ClientId] = clientId,
            [ClientRequest.Parameters.ClientSecret] = clientSecret,
        });

        var payload = DecodeJwtPayload(tokenResponse[TokenResponse.Parameters.AccessToken]!.GetValue<string>());
        var claim = (payload[IanaClaimTypes.AuthorizationDetails] as JsonArray)!;
        Assert.NotNull(claim);
        Assert.Equal(PaymentInitiationWireJson, claim.ToJsonString());
    }

    // The public half only: a private key must never reach a registration endpoint, even in a test.
    private static JsonWebKeySet PublicJwksFor(RsaJsonWebKey privateKey)
    {
        var publicJwk = new RsaJsonWebKey
        {
            Algorithm = privateKey.Algorithm,
            Usage = privateKey.Usage,
            KeyId = privateKey.KeyId,
            Exponent = privateKey.Exponent,
            Modulus = privateKey.Modulus,
        };
        return new JsonWebKeySet([publicJwk]);
    }
}
