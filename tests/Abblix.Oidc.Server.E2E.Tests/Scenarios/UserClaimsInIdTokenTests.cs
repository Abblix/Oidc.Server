// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Text.Json.Nodes;
using System.Web;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.ImplicitFlow;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Features.UserInfo;
using Abblix.Oidc.Server.Model;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Xunit;
using ResponseParameters = Abblix.Oidc.Server.Endpoints.Authorization.Interfaces.AuthorizationResponse.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

/// <summary>
/// OpenID Connect Core 1.0 section 5.4: the claims of the profile, email, address and phone scopes are returned from
/// UserInfo where an access token is issued, and in the ID token only where none is.
/// </summary>
public class UserClaimsInIdTokenTests(TestFactory factory) : TestBase(factory)
{
    private const string ClientId = "e2e-user-claims";

    private static readonly string[] UserClaims =
    [
        IanaClaimTypes.Name,
        IanaClaimTypes.Email,
        IanaClaimTypes.Address,
        IanaClaimTypes.PhoneNumber,
        IanaClaimTypes.PhoneNumberVerified,
    ];

    [Theory]
    [InlineData($"{ResponseTypes.Code} {ResponseTypes.IdToken}", false)]
    [InlineData(ResponseTypes.IdToken, true)]
    public async Task An_id_token_from_the_authorization_endpoint_carries_user_claims_only_on_its_own(
        string responseType, bool carried)
    {
        await using var host = CreateHost();
        var client = host.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = TestServerAddress.BaseAddress,
        });
        var discovery = await FetchDiscoveryAsync(client);

        var uri = QueryHelpers.BuildUri(discovery.AuthorizationEndpoint, new Dictionary<string, string>
        {
            [AuthorizationRequest.Parameters.ClientId] = ClientId,
            [AuthorizationRequest.Parameters.ResponseType] = responseType,
            [AuthorizationRequest.Parameters.RedirectUri] = TestConstants.RedirectUri,
            [AuthorizationRequest.Parameters.Scope] = string.Join(
                ' ', Scopes.OpenId, Scopes.Profile, Scopes.Email, Scopes.Address, Scopes.Phone),
            [AuthorizationRequest.Parameters.Nonce] = Guid.NewGuid().ToString("N"),
            [AuthorizationRequest.Parameters.CodeChallenge] = GeneratePkcePair().Challenge,
            [AuthorizationRequest.Parameters.CodeChallengeMethod] = CodeChallengeMethods.S256,
        });
        using var response = await client.GetAsync(uri, TestContext.Current.CancellationToken);

        Assert.NotNull(response.Headers.Location);
        var callback = HttpUtility.ParseQueryString(response.Headers.Location.Fragment.TrimStart('#'));
        var idToken = callback[ResponseParameters.IdToken];
        Assert.True(idToken is not null, $"No ID token in {response.Headers.Location}");

        var claims = DecodeJwtPayload(idToken);
        Assert.Equal(carried ? UserClaims : [], UserClaims.Where(claims.ContainsKey));
    }

    private WebApplicationFactory<Program> CreateHost()
    {
        var client = new ClientInfo(ClientId)
        {
            TokenEndpointAuthMethod = ClientAuthenticationMethods.None,
            AllowedResponseTypes = [[ResponseTypes.Code, ResponseTypes.IdToken], [ResponseTypes.IdToken]],
            AllowedGrantTypes = [GrantTypes.AuthorizationCode, GrantTypes.Implicit],
            RedirectUris = [new Uri(TestConstants.RedirectUri, UriKind.Absolute)],
        };

        return Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
        {
            services.EnableImplicitFlow();
            // The test host answers claims of its own without looking at the scopes
            services.Replace(ServiceDescriptor.Scoped<IUserClaimsProvider, UserClaimsProvider>());
            services.Replace(ServiceDescriptor.Singleton<IUserInfoProvider>(new KnownUser()));
            services.PostConfigure<OidcOptions>(options => options.Clients = [.. options.Clients, client]);
        }));
    }

    private sealed class KnownUser : IUserInfoProvider
    {
        public Task<JsonObject?> GetUserInfoAsync(AuthSession authSession, IEnumerable<string> requestedClaims)
        {
            var known = new JsonObject
            {
                [IanaClaimTypes.Name] = "Jane Doe",
                [IanaClaimTypes.Email] = "jane@example.com",
                [IanaClaimTypes.Address] = new JsonObject { ["country"] = "GB" },
                [IanaClaimTypes.PhoneNumber] = "+44 20 7946 0000",
                [IanaClaimTypes.PhoneNumberVerified] = true,
            };

            var claims = new JsonObject();
            foreach (var name in requestedClaims.Where(known.ContainsKey))
                claims[name] = known[name]!.DeepClone();

            return Task.FromResult<JsonObject?>(claims);
        }
    }
}
