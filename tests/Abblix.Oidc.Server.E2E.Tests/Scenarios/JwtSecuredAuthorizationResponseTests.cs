// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Text.Json.Nodes;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.Model;
using Xunit;
using RegistrationMembers = Abblix.Oidc.Server.Model.ClientRegistrationRequest.Parameters;
using ResponseParameters = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

public class JwtSecuredAuthorizationResponseTests(TestFactory factory) : TestBase(factory)
{
    [Fact]
    public async Task QueryJwt_packs_authorization_response_into_signed_jwt()
    {
        var httpClient = CreateClient();
        var discovery = await FetchDiscoveryAsync(httpClient);
        var (verifier, challenge) = GeneratePkcePair();

        // No JARM registration is needed: RS256 is the default response signing algorithm (JARM section 3).
        var dcrBody = new JsonObject
        {
            [RegistrationMembers.RedirectUris] = new JsonArray { TestConstants.RedirectUri },
            [RegistrationMembers.GrantTypes] = new JsonArray { GrantTypes.AuthorizationCode },
            [RegistrationMembers.ResponseTypes] = new JsonArray { ResponseTypes.Code },
            [RegistrationMembers.TokenEndpointAuthMethod] = ClientAuthenticationMethods.ClientSecretPost,
        };
        var registered = await RegisterClientAsync(httpClient, discovery, dcrBody);
        var clientId = registered[ClientRegistrationResponse.Parameters.ClientId]!.GetValue<string>();
        var clientSecret = registered[ClientRegistrationResponse.Parameters.ClientSecret]!.GetValue<string>();

        var state = Guid.NewGuid().ToString("N");

        var responseJwt = await AuthorizeAndExtractResponseJwtAsync(httpClient, discovery, new Dictionary<string, string>
        {
            [AuthorizationRequest.Parameters.ClientId] = clientId,
            [AuthorizationRequest.Parameters.ResponseType] = ResponseTypes.Code,
            [AuthorizationRequest.Parameters.RedirectUri] = TestConstants.RedirectUri,
            [AuthorizationRequest.Parameters.Scope] = Scopes.OpenId,
            [AuthorizationRequest.Parameters.State] = state,
            [AuthorizationRequest.Parameters.Nonce] = Guid.NewGuid().ToString("N"),
            [AuthorizationRequest.Parameters.CodeChallenge] = challenge,
            [AuthorizationRequest.Parameters.CodeChallengeMethod] = CodeChallengeMethods.S256,
            [AuthorizationRequest.Parameters.ResponseMode] = ResponseModes.QueryJwt,
        });

        Assert.Equal(3, responseJwt.Split('.').Length);

        var payload = DecodeJwtPayload(responseJwt);

        // JARM section 2.1 mandated claims. Compare the issuer ignoring a trailing slash (Uri.AbsoluteUri keeps one,
        // the issuer identifier does not).
        Assert.Equal(
            discovery.Issuer.AbsoluteUri.TrimEnd('/'),
            payload[ResponseParameters.Issuer]!.GetValue<string>().TrimEnd('/'));
        Assert.Equal(clientId, payload["aud"]!.GetValue<string>());
        Assert.NotNull(payload["exp"]);

        Assert.Equal(state, payload[ResponseParameters.State]!.GetValue<string>());
        var code = payload[ResponseParameters.Code]!.GetValue<string>();
        Assert.False(string.IsNullOrEmpty(code));

        var tokenResponse = await ExchangeCodeForTokensAsync(httpClient, discovery, new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.AuthorizationCode,
            [TokenRequest.Parameters.Code] = code,
            [TokenRequest.Parameters.RedirectUri] = TestConstants.RedirectUri,
            [TokenRequest.Parameters.CodeVerifier] = verifier,
            [ClientRequest.Parameters.ClientId] = clientId,
            [ClientRequest.Parameters.ClientSecret] = clientSecret,
        });

        Assert.NotNull(tokenResponse[TokenResponse.Parameters.AccessToken]);
    }
}
