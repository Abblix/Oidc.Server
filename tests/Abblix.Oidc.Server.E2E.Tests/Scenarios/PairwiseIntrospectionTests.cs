// Abblix OIDC Server Library
// SPDX-FileCopyrightText: Copyright (c) Abblix LLP
// SPDX-License-Identifier: LicenseRef-Abblix-EULA
//
// This software is provided 'as-is', without any express or implied warranty.
// Licensing terms, including free-of-charge use, are stated in LICENSE.md
// in the official repository at https://github.com/Abblix/Oidc.Server

using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Abblix.Jwt;
using Abblix.Oidc.Server.Common;
using Abblix.Oidc.Server.Common.Configuration;
using Abblix.Oidc.Server.Common.Constants;
using Abblix.Oidc.Server.E2E.TestHost.TestInfrastructure;
using Abblix.Oidc.Server.E2E.Tests.Model;
using Abblix.Oidc.Server.E2E.Tests.TestInfrastructure;
using Abblix.Oidc.Server.Endpoints.Introspection.Interfaces;
using Abblix.Oidc.Server.Features;
using Abblix.Oidc.Server.Features.ClientInformation;
using Abblix.Oidc.Server.Features.PairwiseIdentifiers;
using Abblix.Oidc.Server.Features.SecureHttpFetch;
using Abblix.Oidc.Server.Features.UserAuthentication;
using Abblix.Oidc.Server.Features.UserInfo;
using Abblix.Oidc.Server.Model;
using Abblix.Utils;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Xunit;
using RegistrationMembers = Abblix.Oidc.Server.Model.ClientRegistrationRequest.Parameters;

namespace Abblix.Oidc.Server.E2E.Tests.Scenarios;

// RFC 7662 section 2.2: sub is optional, so a protected resource whose sector is not proven is told no identifier of an
// end user, while the one that holds a token itself keeps the identifier it has.
public class PairwiseIntrospectionTests(TestFactory factory) : TestBase(factory)
{
    private const string SectorRedirectUri = TestConstants.RedirectUri;
    private const string SectorDocumentUri = "https://client.example.com/sector.json";
    private const string OtherPathInTheSector = "https://client.example.com/second/cb";
    private const string OwnRedirectUri = "https://own.example.org/cb";
    private const string SectorlessResourceId = "e2e-sectorless-resource";
    private const string StoredResourceId = "e2e-stored-resource";

    private sealed record Registered(string ClientId, string ClientSecret);

    public enum Resource
    {
        RedirectUriInTheSector,
        SectorIdentifierDocument,
        StoredClientOfAHost,
    }

    [Theory]
    [InlineData(Resource.RedirectUriInTheSector)]
    [InlineData(Resource.SectorIdentifierDocument)]
    [InlineData(Resource.StoredClientOfAHost)]
    public async Task A_resource_server_with_no_proof_of_its_sector_is_told_no_identifier(Resource shape)
    {
        await using var host = CreateHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        var ownTokens = await OwnTokensAsync(client, discovery);

        var caller = await TrustedResourceAsync(host, client, discovery, shape);
        var introspected = await IntrospectAsync(client, discovery, AccessTokenOf(ownTokens), caller);

        Assert.True(introspected[IntrospectionSuccess.Parameters.Active]!.GetValue<bool>());
        Assert.Null(introspected[IanaClaimTypes.Sub]);
    }

    // A client whose sector is its own id is told the identifier it would be given
    [Fact]
    public async Task A_resource_server_with_a_sector_of_its_own_is_told_its_identifier()
    {
        await using var host = CreateHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        var ownTokens = await OwnTokensAsync(client, discovery);

        var introspected = await IntrospectAsync(
            client, discovery, AccessTokenOf(ownTokens), new(SectorlessResourceId, TestConstants.ConfidentialClientSecret));

        var expected = new SubjectTypeConverter(new PairwiseSubjectSettings { Salt = Convert.ToBase64String(new byte[32]) })
            .Convert(ReachableUserDeviceHandler.Subject, SectorlessResource());
        Assert.Equal(expected, introspected[IanaClaimTypes.Sub]!.GetValue<string>());
    }

    [Fact]
    public async Task A_client_introspecting_its_own_token_is_told_the_identifier_it_has()
    {
        await using var host = CreateHost();
        var client = CreateClientFor(host);
        var discovery = await FetchDiscoveryAsync(client);
        var (own, ownTokens) = await RegisteredCodeFlowAsync(client, discovery);

        var introspected = await IntrospectAsync(client, discovery, AccessTokenOf(ownTokens), own);

        Assert.Equal(
            DecodeJwtPayload(ownTokens["id_token"]!.GetValue<string>())[IanaClaimTypes.Sub]!
                .GetValue<string>(),
            introspected[IanaClaimTypes.Sub]!.GetValue<string>());
    }

    private static string AccessTokenOf(JsonObject tokens) => tokens["access_token"]!.GetValue<string>();

    private static async Task<JsonObject> OwnTokensAsync(HttpClient client, DiscoveryDocument discovery)
        => (await RegisteredCodeFlowAsync(client, discovery)).Tokens;

    // A client with a sector of its own, whose token a resource server is later shown
    private static async Task<(Registered Client, JsonObject Tokens)> RegisteredCodeFlowAsync(
        HttpClient client, DiscoveryDocument discovery)
    {
        var own = await RegisterAsync(client, discovery, OwnRedirectUri);

        var (verifier, challenge) = GeneratePkcePair();
        var parameters = CodeFlowParameters(own.ClientId, challenge);
        parameters[AuthorizationRequest.Parameters.RedirectUri] = OwnRedirectUri;
        var code = await AuthorizeAndExtractCodeAsync(client, discovery, parameters);

        var tokens = await ExchangeCodeForTokensAsync(client, discovery, new Dictionary<string, string>
        {
            [TokenRequest.Parameters.GrantType] = GrantTypes.AuthorizationCode,
            [TokenRequest.Parameters.Code] = code,
            [TokenRequest.Parameters.RedirectUri] = OwnRedirectUri,
            [TokenRequest.Parameters.CodeVerifier] = verifier,
            [ClientRequest.Parameters.ClientId] = own.ClientId,
            [ClientRequest.Parameters.ClientSecret] = own.ClientSecret,
        });
        return (own, tokens);
    }

    // The permission to be told another client's token is the host's to give
    private static async Task<Registered> TrustedResourceAsync(
        WebApplicationFactory<Program> host, HttpClient client, DiscoveryDocument discovery, Resource shape)
    {
        var trusted = shape switch
        {
            Resource.SectorIdentifierDocument => await RegisterAsync(client, discovery, null, new JsonObject
            {
                [RegistrationMembers.ResponseTypes] = new JsonArray(),
                [RegistrationMembers.GrantTypes] = new JsonArray(GrantTypes.ClientCredentials),
                [RegistrationMembers.SectorIdentifierUri] = SectorDocumentUri,
            }),

            Resource.RedirectUriInTheSector => await RegisterAsync(client, discovery, OtherPathInTheSector),

            Resource.StoredClientOfAHost => new Registered(StoredResourceId, TestConstants.ConfidentialClientSecret),
            _ => throw new ArgumentOutOfRangeException(nameof(shape), shape, null),
        };

        using var scope = host.Services.CreateScope();
        var manager = scope.ServiceProvider.GetRequiredService<IClientInfoManager>();

        if (shape == Resource.StoredClientOfAHost)
        {
            await manager.AddClientAsync(StoredResource());
            return trusted;
        }

        var found = await scope.ServiceProvider.GetRequiredService<IClientInfoProvider>()
            .TryFindClientAsync(trusted.ClientId);
        Assert.NotNull(found);
        await manager.UpdateClientAsync(found with { AllowCrossClientIntrospection = true });
        return trusted;
    }

    private static async Task<Registered> RegisterAsync(
        HttpClient client, DiscoveryDocument discovery, string? redirectUri, JsonObject? metadata = null)
    {
        metadata ??= new JsonObject();
        if (redirectUri != null)
            metadata[RegistrationMembers.RedirectUris] = new JsonArray(redirectUri);

        metadata[RegistrationMembers.SubjectType] = SubjectTypes.Pairwise;
        metadata[RegistrationMembers.TokenEndpointAuthMethod] = ClientAuthenticationMethods.ClientSecretPost;

        var registered = await RegisterClientAsync(client, discovery, metadata);
        return new Registered(
            registered[ClientRegistrationResponse.Parameters.ClientId]!.GetValue<string>(),
            registered[ClientRegistrationResponse.Parameters.ClientSecret]!.GetValue<string>());
    }

    private static async Task<JsonObject> IntrospectAsync(
        HttpClient client, DiscoveryDocument discovery, string token, Registered caller)
    {
        using var response = await FormPostHelpers.PostFormAsync(client, discovery.IntrospectionEndpoint!,
            new Dictionary<string, string>
            {
                [ClientRequest.Parameters.ClientId] = caller.ClientId,
                [ClientRequest.Parameters.ClientSecret] = caller.ClientSecret,
                [IntrospectionRequest.Parameters.Token] = token,
            });
        var raw = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.True(response.IsSuccessStatusCode, $"{(int)response.StatusCode}: {raw}");
        return JsonNode.Parse(raw)!.AsObject();
    }

    private static ClientInfo Declared(string clientId) => new(clientId)
    {
        ClientSecrets = [new ClientSecret { Sha512Hash = SHA512.HashData(Encoding.UTF8.GetBytes(TestConstants.ConfidentialClientSecret)) }],
        TokenEndpointAuthMethod = ClientAuthenticationMethods.ClientSecretPost,
    };

    private static ClientInfo SectorlessResource() => Declared(SectorlessResourceId) with
    {
        AllowedGrantTypes = [GrantTypes.ClientCredentials],
        SubjectType = SubjectTypes.Pairwise,
        AllowCrossClientIntrospection = true,
    };

    // A stored client the host gave the permission to, with no key published in its sector
    private static ClientInfo StoredResource() => Declared(StoredResourceId) with
    {
        AllowedGrantTypes = [GrantTypes.ClientCredentials],
        SubjectType = SubjectTypes.Pairwise,
        SectorIdentifier = "client.example.com",
        AllowCrossClientIntrospection = true,
    };

    private WebApplicationFactory<Program> CreateHost()
        => Factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
        {
            services.AddPairwiseSubjectIdentifiers(
                new PairwiseSubjectSettings { Salt = Convert.ToBase64String(new byte[32]) });
            services.PostConfigure<OidcOptions>(options =>
                options.Clients = [.. options.Clients, SectorlessResource()]);

            // The library's own claims provider, which names the end user to each client as a host's does
            services.Replace(ServiceDescriptor.Scoped<IUserClaimsProvider, UserClaimsProvider>());
            services.Replace(ServiceDescriptor.Singleton<IUserInfoProvider, KnownUser>());
            services.Replace(ServiceDescriptor.Singleton<ISecureHttpFetcher>(new SectorDocument()));
        }));

    private static HttpClient CreateClientFor(WebApplicationFactory<Program> host)
        => host.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = TestServerAddress.BaseAddress,
        });

    private sealed class KnownUser : IUserInfoProvider
    {
        public Task<JsonObject?> GetUserInfoAsync(AuthSession authSession, IEnumerable<string> requestedClaims)
            => Task.FromResult<JsonObject?>(new JsonObject());
    }

    // The sector document the sector's host publishes
    private sealed class SectorDocument : ISecureHttpFetcher
    {
        public Task<Result<T, OidcError>> FetchAsync<T>(Uri uri)
        {
            Assert.Equal(SectorDocumentUri, uri.AbsoluteUri);
            return Task.FromResult<Result<T, OidcError>>((T)(object)new[] { new Uri(SectorRedirectUri) });
        }
    }
}
