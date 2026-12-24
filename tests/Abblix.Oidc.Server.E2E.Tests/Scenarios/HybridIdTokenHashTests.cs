// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using System.Web;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Features.ImplicitFlow;
using Abblix.Oidc.Server.Model;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Xunit;
using RegistrationMembers = Abblix.Oidc.Server.Model.ClientRegistrationRequest.Parameters;
using ResponseParameters = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

/// <summary>
/// The ID token of a hybrid response carries the hashes of the code and the access token issued beside it (OpenID
/// Connect Core 1.0 sections 3.3.2.11 and 3.2.2.10), whichever side of the core registration the host enables the
/// Implicit Flow on.
/// </summary>
public class HybridIdTokenHashTests(TestFactory factory) : TestBase(factory)
{
    [Theory]
    [InlineData(true, "code id_token")]
    [InlineData(true, "code id_token token")]
    [InlineData(false, "code id_token")]
    [InlineData(false, "code id_token token")]
    public async Task TheIdToken_HashesTheCodeAndTheAccessTokenBesideIt(bool enabledBeforeTheCore, string responseType)
    {
        await using var application = Factory.WithWebHostBuilder(
            builder => builder.ConfigureTestServices(services => EnableImplicitFlow(services, enabledBeforeTheCore)));
        var client = application.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = TestServerAddress.BaseAddress,
        });
        var discovery = await FetchDiscoveryAsync(client);
        var registered = await RegisterClientAsync(client, discovery, new JsonObject
        {
            [RegistrationMembers.RedirectUris] = new JsonArray { TestConstants.RedirectUri },
            [RegistrationMembers.GrantTypes] = new JsonArray { GrantTypes.AuthorizationCode, GrantTypes.Implicit },
            [RegistrationMembers.ResponseTypes] = new JsonArray { responseType },
        });
        var (_, challenge) = GeneratePkcePair();
        var parameters = new Dictionary<string, string>
        {
            [AuthorizationRequest.Parameters.ClientId] = registered[RegistrationMembers.ClientId]!.GetValue<string>(),
            [AuthorizationRequest.Parameters.ResponseType] = responseType,
            [AuthorizationRequest.Parameters.RedirectUri] = TestConstants.RedirectUri,
            [AuthorizationRequest.Parameters.Scope] = Scopes.OpenId,
            [AuthorizationRequest.Parameters.Nonce] = Guid.NewGuid().ToString("N"),
            [AuthorizationRequest.Parameters.CodeChallenge] = challenge,
            [AuthorizationRequest.Parameters.CodeChallengeMethod] = CodeChallengeMethods.S256,
        };
        var response = await client.GetAsync(
            QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, parameters), TestContext.Current.CancellationToken);

        var issued = HttpUtility.ParseQueryString(response.Headers.Location!.Fragment.TrimStart('#'));
        var idToken = issued[ResponseParameters.IdToken];
        Assert.True(idToken is not null, $"No ID token in {response.Headers.Location}");
        var claims = DecodeJwtPayload(idToken);
        var accessToken = issued[ResponseParameters.AccessToken];
        Assert.Equal(responseType.Split(' ').Contains(ResponseTypes.Token), accessToken is not null);

        Assert.Equal(LeftHalfHash(issued[ResponseParameters.Code]!), claims["c_hash"]?.GetValue<string>());
        Assert.Equal(
            accessToken is null ? null : LeftHalfHash(accessToken),
            claims["at_hash"]?.GetValue<string>());
    }

    private static void EnableImplicitFlow(IServiceCollection services, bool beforeTheCore)
    {
        if (!beforeTheCore)
        {
            services.EnableImplicitFlow();
            return;
        }

        // The host's own registrations have run by now, so what the call adds is put ahead of them
        var enabled = new ServiceCollection().EnableImplicitFlow();
        for (var i = 0; i < enabled.Count; i++)
            services.Insert(i, enabled[i]);
    }

    private static string LeftHalfHash(string value)
        => Base64Url.EncodeToString(SHA256.HashData(Encoding.ASCII.GetBytes(value)).AsSpan(0, 16));
}
